#!/usr/bin/env bash
##
# maldetect-ng standalone v1.0.0
#             (C) 2002-2026, R-fx Networks <proj@rfxn.com>
#             (C) 2026, Ryan MacDonald <ryan@rfxn.com>
#             (C) 2026, w3llr00t3d
# This program may be freely redistributed under the terms of the GNU GPL v2
#
# --- Fork Modification Notice ---
# Modified by w3llr00t3d, 2026:
# Forked as maldetect-ng; added 3 levels of yara forge rules support
# This file: a single-file bash tool that brings most maldetect-ng additions
# to hosts without LMD: YARA Forge rule packages, reports grouped by
# signature and hash, VirusTotal hash lookups, SBOM (CISA KEV) scan on hit,
# full scan on hit, triage context with sibling sweep and access log
# timeline, and hash/signature/path allowlists.
# See CHANGELOG or Git history for detailed commit logs.
##
# Usage: maldetect-ng-standalone.sh --help

set -o pipefail
umask 077
export LC_ALL=C

MDNG_VERSION="1.0.0"
MDNG_SELF=$(readlink -f "$0" 2>/dev/null || echo "$0")
MDNG_NAME="maldetect-ng standalone"

# ---------------------------------------------------------------------------
# Defaults (override in the config file or per run with -co key=value,...)
# ---------------------------------------------------------------------------
set_defaults() {
	if [ "$(id -u)" = "0" ]; then
		statedir="/var/lib/maldetect-ng"
	else
		statedir="${XDG_DATA_HOME:-$HOME/.local/share}/maldetect-ng"
	fi

	# scanning
	scan_max_filesize="2097152"     # bytes, 0 = no limit
	scan_min_filesize="24"          # bytes
	scan_days="0"                   # only files changed in the last N days, 0 = all
	scan_exclude_paths="/proc /sys /dev /run"
	scan_exclude_regex=""           # extended regex on full path
	scan_threads="0"                # yara threads, 0 = engine default
	scan_timeout="0"                # yara per-run timeout in seconds, 0 = none
	scan_clamav="auto"              # auto | 0 | 1
	scan_hash_sigs="auto"           # auto | 0 | 1 (md5/sha256 signature lists)
	hash_sig_files=""               # extra files: HASH:SIZE:NAME or HASH:NAME per line
	yara_rules_extra=""             # extra .yar/.yara files (auto-adds LMD rfxn.yara/custom.yara)

	# YARA Forge
	scan_yara_forge="1"
	scan_yara_forge_tier="core"     # core | extended | full
	scan_yara_forge_update="1"      # fetch latest when the scan runs and rules are older than forge_max_age_hours
	scan_yara_forge_release="latest"
	scan_yara_forge_url=""          # mirror zip URL (skips GitHub lookup and digest check)
	forge_max_age_hours="168"

	# reports
	report_group_hits="1"
	report_json="1"

	# allowlists
	ignore_hashes=""                # MD5, SHA-1 or SHA-256, comma or space separated
	ignore_hashes_file=""
	ignore_sigs=""                  # extended regex on signature name
	ignore_paths=""                 # extended regex on full path

	# VirusTotal
	vt_lookup="0"
	vt_api_key=""
	vt_api_url="https://www.virustotal.com/api/v3/files"   # config file only
	vt_request_interval="20"
	vt_max_lookups="30"
	vt_cache_hours="24"
	vt_notable_engines="Kaspersky,Microsoft,ESET-NOD32,BitDefender,Sophos,Symantec,ClamAV,Google"
	vt_max_engines="5"

	# SBOM scan on hit (syft | grype); commands may only be set in the config file
	sbom_scan_on_hit="0"
	syft_command="syft scan dir:/ -o syft-json --quiet --select-catalogers os"
	grype_command="grype --quiet -o json"
	sbom_kev_only="1"
	sbom_timeout="1800"
	sbom_max_lines="200"

	# full scan on hit
	full_scan_on_hit="0"

	# triage
	triage_context="1"
	triage_siblings="1"
	triage_sibling_window="900"     # seconds around the hit's mtime
	triage_sibling_depth="3"
	triage_sibling_max="15"
	triage_owner_pct="5"            # owners with fewer than this % of files in the tree are uncommon
	triage_timeline="1"
	triage_timeline_log_paths=""    # globs; empty = common Apache/nginx/LiteSpeed/cPanel/Plesk locations (config file only)
	triage_timeline_max_lines="200000"
	triage_timeline_max_rows="5"

	# alerts
	email_alert="0"
	email_addr=""
	email_subj="maldet alert from"
}

# Settings that run commands or read arbitrary paths as root: config file only
CONF_ONLY="syft_command grype_command triage_timeline_log_paths statedir vt_api_url"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
QUIET=0
say()  { [ "$QUIET" = "1" ] || printf '%s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; eventlog "warning: $*"; }
die()  { printf 'error: %s\n' "$*" >&2; eventlog "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
eventlog() {
	[ -n "${statedir:-}" ] && [ -d "$statedir" ] || return 0
	printf '%s %s[%s]: %s\n' "$(date '+%b %d %Y %H:%M:%S')" "mdng" "$$" "$*" >> "$statedir/event_log" 2>/dev/null
}
is_true() { case "$1" in 1|yes|true|on) return 0 ;; *) return 1 ;; esac; }
is_uint() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
oneline() { tr '\t\r\n' '   '; }
mktempf() { mktemp "${TMPDIR:-/tmp}/mdng.XXXXXXXX"; }

TMPFILES=()
cleanup() { local f; for f in "${TMPFILES[@]}"; do [ -n "$f" ] && rm -rf -- "$f"; done; }
trap cleanup EXIT
trap 'exit 130' INT TERM
# mk_tmp VAR / mk_tmpd VAR: create a temp file/dir removed at exit (no subshell, so it is tracked)
mk_tmp() { local _f; _f=$(mktempf) || die "mktemp failed"; TMPFILES+=("$_f"); printf -v "$1" '%s' "$_f"; }
mk_tmpd() { local _d; _d=$(mktemp -d "${TMPDIR:-/tmp}/mdng.XXXXXXXX") || die "mktemp failed"; TMPFILES+=("$_d"); printf -v "$1" '%s' "$_d"; }

valid_key() {
	case "$1" in
		''|*[!a-z0-9_]*) return 1 ;;
	esac
	declare -F "$1" >/dev/null && return 1
	return 0
}

# config file: plain key="value" lines; parsed, never sourced
load_config() {
	local file="$1" line key val
	[ -r "$file" ] || return 0
	while IFS= read -r line || [ -n "$line" ]; do
		line="${line#"${line%%[![:space:]]*}"}"
		case "$line" in ''|'#'*) continue ;; esac
		key="${line%%=*}"; val="${line#*=}"
		[ "$key" = "$line" ] && continue
		key="${key%"${key##*[![:space:]]}"}"
		valid_key "$key" || { warn "config $file: bad key '$key'"; continue; }
		val="${val#"${val%%[![:space:]]*}"}"
		case "$val" in
			\"*) val="${val#\"}"; val="${val%%\"*}" ;;
			\'*) val="${val#\'}"; val="${val%%\'*}" ;;
			*) val="${val%%[[:space:]]#*}"; val="${val%"${val##*[![:space:]]}"}" ;;
		esac
		printf -v "$key" '%s' "$val"
	done < "$file"
}

apply_co() {
	local spec="$1" pair key val
	local IFS=','
	for pair in $spec; do
		key="${pair%%=*}"; val="${pair#*=}"
		[ "$key" = "$pair" ] && die "-co: expected key=value, got '$pair'"
		valid_key "$key" || die "-co: bad key '$key'"
		case " $CONF_ONLY " in *" $key "*) die "-co: $key can only be set in the config file" ;; esac
		printf -v "$key" '%s' "$val"
	done
}

hostname_s() { hostname 2>/dev/null || uname -n; }
new_scanid() { printf '%s.%s' "$(date +%y%m%d-%H%M)" "$$"; }

resolve_scanid() {
	local id="$1"
	if [ -z "$id" ] || [ "$id" = "latest" ]; then
		id=$(ls -1t "$sessdir"/meta.* 2>/dev/null | head -n1)
		id="${id##*/meta.}"
	fi
	[ -n "$id" ] && [ -f "$sessdir/meta.$id" ] || die "no such scan: ${1:-latest}"
	printf '%s' "$id"
}

meta_get() { awk -F'\t' -v k="$2" '$1==k{sub(/^[^\t]*\t/,""); print; exit}' "$sessdir/meta.$1" 2>/dev/null; }
meta_set() {
	local f="$sessdir/meta.$1" t
	mk_tmp t
	{ [ -f "$f" ] && awk -F'\t' -v k="$2" '$1!=k' "$f"; printf '%s\t%s\n' "$2" "$3"; } > "$t" && cat "$t" > "$f"
}

need_jq() { have jq || { warn "$1 needs jq (apt/dnf install jq)"; return 1; }; }

# ---------------------------------------------------------------------------
# YARA engines
# ---------------------------------------------------------------------------
yara_engine() {
	if have yara; then echo yara
	elif have yr; then echo yr
	fi
}

yara_version_ok_for_full() {
	local v
	if have yara; then
		v=$(yara --version 2>/dev/null) || return 1
		awk -v v="$v" 'BEGIN{split(v,a,"."); exit !((a[1]>4)||(a[1]==4&&a[2]>=3))}'
	else
		have yr
	fi
}

# compile test (and optional precompile) of a rules file
yara_compile() {
	local src="$1" out="$2"
	if have yarac; then
		yarac -w "$src" "$out" 2>/dev/null
	elif have yr; then
		yr compile "$src" -o "$out" >/dev/null 2>&1
	elif have yara; then
		yara -w "$src" /dev/null >/dev/null 2>&1 && return 2
	else
		return 1
	fi
}

# ---------------------------------------------------------------------------
# YARA Forge update
# ---------------------------------------------------------------------------
forge_dir() { printf '%s/sigs/yara-forge' "$statedir"; }

forge_update() {
	local force="$1" tier="$scan_yara_forge_tier" rel="$scan_yara_forge_release"
	local dir url digest tag api meta zip x y src lockfd cur
	dir=$(forge_dir)
	case "$tier" in core|extended|full) ;; *) die "scan_yara_forge_tier must be core, extended or full" ;; esac
	[ -n "$(yara_engine)" ] || { warn "YARA Forge needs yara or yr (YARA-X)"; return 1; }
	if [ "$tier" = "full" ] && ! yara_version_ok_for_full; then
		warn "the full tier needs YARA 4.3+ or YARA-X"; return 1
	fi
	have curl || { warn "YARA Forge update needs curl"; return 1; }
	mkdir -p "$dir" || return 1

	exec {lockfd}>"$dir/.lock"
	if have flock && ! flock -w 600 "$lockfd"; then warn "YARA Forge update already running"; return 1; fi

	if [ -n "$scan_yara_forge_url" ]; then
		url="$scan_yara_forge_url"; tag="mirror:$(printf '%s' "$url" | sha256sum | cut -c1-12)"; digest=""
	else
		need_jq "YARA Forge update" || return 1
		if [ "$rel" = "latest" ]; then
			api="https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
		else
			api="https://api.github.com/repos/YARAHQ/yara-forge/releases/tags/$rel"
		fi
		mk_tmp meta
		if ! curl -fsSL --max-time 60 -H 'Accept: application/vnd.github+json' "$api" -o "$meta"; then
			warn "YARA Forge: release lookup failed ($api)"; return 1
		fi
		tag=$(jq -r '.tag_name // empty' "$meta")
		url=$(jq -r --arg n "yara-forge-rules-$tier.zip" '.assets[]? | select(.name==$n) | .browser_download_url' "$meta" | head -n1)
		digest=$(jq -r --arg n "yara-forge-rules-$tier.zip" '.assets[]? | select(.name==$n) | .digest // empty' "$meta" | head -n1)
		[ -n "$url" ] && [ -n "$tag" ] || { warn "YARA Forge: no $tier package in release ${tag:-$rel}"; return 1; }
	fi

	cur=$(cat "$dir/VERSION" 2>/dev/null)
	if [ "$force" != "1" ] && [ "$cur" = "$tag $tier" ] && [ -s "$dir/yara-forge.yar" ]; then
		say "YARA Forge $tier rules are current ($tag)"
		touch "$dir/VERSION"
		return 0
	fi

	mk_tmpd x; zip="$x/forge.zip"
	say "downloading YARA Forge $tier rules ($tag)"
	curl -fsSL --max-time 600 "$url" -o "$zip" || { warn "YARA Forge: download failed"; return 1; }
	if [ -n "$digest" ]; then
		case "$digest" in
			sha256:*) [ "$(sha256sum "$zip" | cut -d' ' -f1)" = "${digest#sha256:}" ] || { warn "YARA Forge: SHA-256 mismatch, keeping current rules"; return 1; } ;;
			*) warn "YARA Forge: unknown digest type '$digest'" ;;
		esac
	elif [ -z "$scan_yara_forge_url" ]; then
		warn "YARA Forge: release publishes no digest, relying on compile test"
	fi
	mkdir -p "$x/u"
	if have unzip; then
		unzip -qq -o "$zip" -d "$x/u" || { warn "YARA Forge: unzip failed"; return 1; }
	elif have python3; then
		python3 -I -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$zip" "$x/u" || { warn "YARA Forge: unzip failed"; return 1; }
	else
		warn "YARA Forge: needs unzip or python3"; return 1
	fi
	src=$(find "$x/u" -type f -name '*.yar' -size +0 | head -n1)
	[ -n "$src" ] || { warn "YARA Forge: no .yar file in package"; return 1; }

	y="$x/rules.yarc"
	yara_compile "$src" "$y"
	case $? in
		0) ;;
		2) y="" ;;
		*) warn "YARA Forge: rules do not compile with local engine, keeping current rules"; return 1 ;;
	esac
	cp -f "$src" "$dir/yara-forge.yar.new" && mv -f "$dir/yara-forge.yar.new" "$dir/yara-forge.yar" || return 1
	if [ -n "$y" ] && [ -s "$y" ]; then
		cp -f "$y" "$dir/yara-forge.yarc.new" && mv -f "$dir/yara-forge.yarc.new" "$dir/yara-forge.yarc"
		printf '%s\n' "$(yara_engine)" > "$dir/yarc.engine"
	else
		rm -f "$dir/yara-forge.yarc" "$dir/yarc.engine"
	fi
	printf '%s %s\n' "$tag" "$tier" > "$dir/VERSION"
	say "YARA Forge $tier rules installed: $tag ($(grep -c '^[[:space:]]*\(private \|global \)*rule ' "$dir/yara-forge.yar") rules)"
	eventlog "YARA Forge $tier rules updated to $tag"
	return 0
}

forge_maybe_update() {
	is_true "$scan_yara_forge" || return 0
	local v; v="$(forge_dir)/VERSION"
	if [ ! -s "$(forge_dir)/yara-forge.yar" ]; then
		forge_update 0 || warn "YARA Forge rules unavailable, scanning without them"
		return 0
	fi
	if is_true "$scan_yara_forge_update" && is_uint "$forge_max_age_hours" && [ "$forge_max_age_hours" -gt 0 ]; then
		if [ -n "$(find "$v" -mmin +$((forge_max_age_hours * 60)) 2>/dev/null)" ] || ! grep -q " $scan_yara_forge_tier\$" "$v" 2>/dev/null; then
			forge_update 0 || warn "YARA Forge update failed, using current rules"
		fi
	fi
}

# ---------------------------------------------------------------------------
# scanning
# ---------------------------------------------------------------------------
build_filelist() {
	local out="$1"; shift
	local -a prune=() fargs=()
	local p
	for p in $scan_exclude_paths "$statedir"; do
		[ -n "$p" ] || continue
		[ ${#prune[@]} -gt 0 ] && prune+=(-o)
		prune+=(-path "$p")
	done
	prune+=(-o -path "${TMPDIR:-/tmp}/mdng.*")
	fargs=(-type f ! -name $'*\n*')
	is_uint "$scan_min_filesize" && [ "$scan_min_filesize" -gt 0 ] && fargs+=(-size "+$((scan_min_filesize - 1))c")
	is_uint "$scan_max_filesize" && [ "$scan_max_filesize" -gt 0 ] && fargs+=(-size "-$((scan_max_filesize + 1))c")
	is_uint "$scan_days" && [ "$scan_days" -gt 0 ] && fargs+=( \( -mtime "-$scan_days" -o -ctime "-$scan_days" \) )
	find "$@" \( "${prune[@]}" \) -prune -o "${fargs[@]}" -print 2>/dev/null > "$out"
	if [ -n "$scan_exclude_regex" ]; then
		grep -Ev -- "$scan_exclude_regex" "$out" > "$out.f"; mv -f "$out.f" "$out"
	fi
}

# hits are written as: SIGNATURE <tab> PATH
run_hash_sigs() {
	local list="$1" hits="$2" sigs=() f algo db sums len
	is_true "$scan_hash_sigs" || [ "$scan_hash_sigs" = "auto" ] || return 0
	for f in /usr/local/maldetect/sigs/md5v2.dat /usr/local/maldetect/sigs/custom.md5.dat \
		/usr/local/maldetect/sigs/sha256v2.dat /usr/local/maldetect/sigs/custom.sha256.dat \
		"$statedir/sigs/custom.md5.dat" "$statedir/sigs/custom.sha256.dat" $hash_sig_files; do
		[ -s "$f" ] && sigs+=("$f")
	done
	[ ${#sigs[@]} -gt 0 ] || return 0
	for algo in md5 sha256; do
		mk_tmp db; len=64; [ "$algo" = md5 ] && len=32
		for f in "${sigs[@]}"; do
			awk -F: -v L="$len" 'length($1)==L && $1 ~ /^[0-9a-fA-F]+$/ {print tolower($1) "\t" $NF}' "$f"
		done > "$db"
		[ -s "$db" ] || continue
		say "  hash signatures: $algo ($(wc -l < "$db") sigs)"
		mk_tmp sums
		tr '\n' '\0' < "$list" | xargs -0 -r "${algo}sum" -- 2>/dev/null > "$sums"
		awk -v A="$algo" 'BEGIN{FS="\t"; P=(A=="md5")?"{MD5}":"{SHA256}"}
			NR==FNR{s[$1]=$2; next}
			{ h=substr($0,1,index($0," ")-1); p=substr($0,index($0," ")+2);
			  if (substr(h,1,1)=="\\") next;
			  if (h in s) { n=s[h]; if (n !~ /^\{/) n=P n; print n "\t" p } }' "$db" "$sums" >> "$hits"
	done
}

run_clamav() {
	local list="$1" hits="$2" bin out
	case "$scan_clamav" in 0|no|false|off) return 0 ;; esac
	if have clamdscan && clamdscan --version >/dev/null 2>&1 && { [ -S /var/run/clamav/clamd.ctl ] || [ -S /run/clamd.scan/clamd.sock ] || [ -S /var/run/clamd.scan/clamd.sock ]; }; then
		bin=(clamdscan --fdpass --no-summary --infected -f "$list")
	elif have clamscan; then
		bin=(clamscan --no-summary --infected -f "$list")
	else
		[ "$scan_clamav" = "auto" ] || warn "ClamAV requested but clamscan is not installed"
		return 0
	fi
	say "  ClamAV: ${bin[0]}"
	mk_tmp out
	"${bin[@]}" > "$out" 2>/dev/null
	sed -n 's/^\(.*\): \(.*\) FOUND$/{CAV}\2\t\1/p' "$out" >> "$hits"
}

yara_rule_files() {
	local f
	if is_true "$scan_yara_forge" && [ -s "$(forge_dir)/yara-forge.yar" ]; then
		echo "$(forge_dir)/yara-forge.yar"
	fi
	for f in /usr/local/maldetect/sigs/rfxn.yara /usr/local/maldetect/sigs/custom.yara \
		"$statedir/sigs/custom.yar" $yara_rules_extra; do
		[ -s "$f" ] && echo "$f"
	done
}

# yara/yr output: RULE PATH
run_yara() {
	local list="$1" hits="$2" eng rf out compiled args
	eng=$(yara_engine)
	[ -n "$eng" ] || { [ -n "$(yara_rule_files)" ] && warn "YARA rules present but neither yara nor yr is installed"; return 0; }
	while IFS= read -r rf; do
		mk_tmp out; compiled=""
		if [ "$rf" = "$(forge_dir)/yara-forge.yar" ] && [ -s "$(forge_dir)/yara-forge.yarc" ] && \
			[ "$(cat "$(forge_dir)/yarc.engine" 2>/dev/null)" = "$eng" ]; then
			compiled="$(forge_dir)/yara-forge.yarc"
		fi
		say "  YARA ($eng): ${rf##*/}"
		if [ "$eng" = "yara" ]; then
			args=(-w -f)
			is_uint "$scan_threads" && [ "$scan_threads" -gt 0 ] && args+=(-p "$scan_threads")
			is_uint "$scan_timeout" && [ "$scan_timeout" -gt 0 ] && args+=(-a "$scan_timeout")
			if yara --help 2>&1 | grep -q -- '--scan-list'; then
				if [ -n "$compiled" ]; then
					yara "${args[@]}" -C "$compiled" --scan-list "$list" > "$out" 2>/dev/null || \
						yara "${args[@]}" "$rf" --scan-list "$list" > "$out" 2>/dev/null
				else
					yara "${args[@]}" "$rf" --scan-list "$list" > "$out" 2>/dev/null
				fi
			else
				[ -z "$compiled" ] && { mk_tmp compiled; yarac -w "$rf" "$compiled" 2>/dev/null || compiled=""; }
				while IFS= read -r f; do
					if [ -n "$compiled" ]; then yara "${args[@]}" -C "$compiled" "$f"; else yara "${args[@]}" "$rf" "$f"; fi
				done < "$list" > "$out" 2>/dev/null
			fi
		else
			[ -z "$compiled" ] && { mk_tmp compiled; yr compile "$rf" -o "$compiled" >/dev/null 2>&1 || compiled=""; }
			[ -n "$compiled" ] || { warn "yr could not compile $rf"; continue; }
			while IFS= read -r f; do yr scan -C "$compiled" "$f" 2>/dev/null; done < "$list" > "$out"
		fi
		awk '{ i=index($0," "); if (i>1) print "{YARA}" substr($0,1,i-1) "\t" substr($0,i+1) }' "$out" >> "$hits"
	done < <(yara_rule_files)
}

# keep one hit per file (first engine wins), add md5 and sha256:
# SIG <tab> PATH <tab> MD5 <tab> SHA256
finalize_hits() {
	local raw="$1" out="$2" sig path md5 sha ign t
	mk_tmp t
	awk -F'\t' 'NF>=2 && !seen[$2]++' "$raw" > "$t"
	ign=" $(printf '%s' "$ignore_hashes" | tr ',A-F' ' a-f') "
	if [ -n "$ignore_hashes_file" ] && [ -r "$ignore_hashes_file" ]; then
		ign="$ign $(grep -Eo '^[0-9a-fA-F]{32,64}' "$ignore_hashes_file" | tr 'A-F\n' 'a-f ') "
	fi
	: > "$out"
	while IFS=$'\t' read -r sig path; do
		[ -f "$path" ] || continue
		if [ -n "$ignore_paths" ] && printf '%s\n' "$path" | grep -Eq -- "$ignore_paths"; then continue; fi
		if [ -n "$ignore_sigs" ] && printf '%s\n' "$sig" | grep -Eq -- "$ignore_sigs"; then continue; fi
		md5=$(md5sum -- "$path" 2>/dev/null | cut -d' ' -f1)
		sha=$(sha256sum -- "$path" 2>/dev/null | cut -d' ' -f1)
		if [ "$ign" != "  " ]; then
			case "$ign" in *" $md5 "*|*" $sha "*) eventlog "allowlisted by hash: $path"; continue ;; esac
			if printf '%s' "$ign" | grep -Eq '(^| )[0-9a-f]{40}( |$)'; then
				case "$ign" in *" $(sha1sum -- "$path" 2>/dev/null | cut -d' ' -f1) "*) continue ;; esac
			fi
		fi
		printf '%s\t%s\t%s\t%s\n' "$(printf '%s' "$sig" | oneline)" "$path" "$md5" "$sha"
	done < "$t" | sort -t$'\t' -k1,1 -k3,3 -k2,2 >> "$out"
}

# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------
# vt.SCANID / vt.cache lines: MD5 <tab> STATUS <tab> MAL <tab> SUSP <tab> TOTAL <tab> LABEL <tab> DETECTIONS [<tab> EPOCH]
vt_lookup_scan() {
	local id="$1" hits="$sessdir/hits.$1" out="$sessdir/vt.$1" cache="$sessdir/vt.cache"
	local hdr resp code h line n=0 now max ttl first=1 notable
	[ -s "$hits" ] || return 0
	[ -n "$vt_api_key" ] || { warn "vt_lookup needs vt_api_key"; return 1; }
	need_jq "VirusTotal lookup" || return 1
	have curl || { warn "VirusTotal lookup needs curl"; return 1; }
	mk_tmp hdr; printf 'x-apikey: %s\n' "$vt_api_key" > "$hdr"
	mk_tmp resp; now=$(date +%s)
	max="$vt_max_lookups"; is_uint "$max" || max=30
	ttl=$(( ${vt_cache_hours:-24} * 3600 ))
	touch "$cache"
	: > "$out"
	notable="$vt_notable_engines"
	for h in $(cut -f3 "$hits" | sort -u); do
		[ -n "$h" ] || continue
		line=$(awk -F'\t' -v h="$h" -v now="$now" -v ttl="$ttl" '$1==h && (now-$8)<ttl {l=$0} END{print l}' "$cache")
		if [ -n "$line" ]; then
			printf '%s\n' "$line" | cut -f1-7 >> "$out"; continue
		fi
		if [ "$max" -gt 0 ] && [ "$n" -ge "$max" ]; then
			printf '%s\tnotchecked\t\t\t\t\tvt_max_lookups reached\n' "$h" >> "$out"; continue
		fi
		[ "$first" = "1" ] || sleep "${vt_request_interval:-20}"
		first=0; n=$((n + 1))
		say "  VirusTotal: $h"
		code=$(curl -sS --max-time 60 -H @"$hdr" -o "$resp" -w '%{http_code}' "${vt_api_url%/}/$h" 2>/dev/null)
		case "$code" in
			200)
				line=$(jq -r --arg h "$h" --arg notable "$notable" --argjson max "${vt_max_engines:-5}" '
					(.data.attributes // {}) as $a
					| ($a.last_analysis_stats // {}) as $s
					| (($s.malicious//0)+($s.suspicious//0)+($s.undetected//0)+($s.harmless//0)) as $tot
					| ($notable | split(",") | map(select(length>0))) as $n
					| [($a.last_analysis_results // {}) | to_entries[] | select(.value.category=="malicious")] as $d
					| ([ $n[] as $e | $d[] | select(.key==$e) ] + [ $d[] | select(.key as $k | ($n | index([$k])) == null) ])
					| .[:$max] | map("\(.key): \(.value.result // "malicious")") | join(", ") as $dl
					| [$h, "ok", ($s.malicious//0), ($s.suspicious//0), $tot,
					   ($a.popular_threat_classification.suggested_threat_label // ""), $dl] | @tsv' "$resp" 2>/dev/null)
				[ -n "$line" ] || line="$h	error				bad response"
				;;
			404) line="$h	notfound					" ;;
			401|403) line="$h	error					HTTP $code: API key rejected" ;;
			429) line="$h	error					HTTP 429: quota exceeded" ;;
			*) line="$h	error					HTTP ${code:-000}" ;;
		esac
		printf '%s\n' "$line" >> "$out"
		case "$line" in *$'\t'ok$'\t'*|*$'\t'notfound$'\t'*)
			{ awk -F'\t' -v h="$h" '$1!=h' "$cache"; printf '%s\t%s\n' "$line" "$now"; } > "$cache.new" && mv -f "$cache.new" "$cache" ;;
		esac
	done
	eventlog "VirusTotal lookup for scan $id: $n requests"
}

# ---------------------------------------------------------------------------
# SBOM scan
# ---------------------------------------------------------------------------
sbom_scan() {
	local id="$1" out="$sessdir/sbom.$1" raw err t0 t1 rc syft grype
	syft="${syft_command%% *}"; grype="${grype_command%% *}"
	{
		printf 'SBOM:    %s\nScanner: %s\n' "$syft_command" "$grype_command"
	} > "$out.hdr"
	if ! have "$syft" || ! have "$grype"; then
		printf 'Result:  Skipped, %s not installed\n' "$(have "$syft" || echo "$syft")$(have "$syft" || have "$grype" || echo ' and ')$(have "$grype" || echo "$grype")" > "$out"
		cat "$out.hdr" >> "$out"; rm -f "$out.hdr"; return 0
	fi
	say "running SBOM vulnerability scan ($syft | $grype)"
	mk_tmp raw; mk_tmp err; t0=$(date +%s)
	if is_uint "$sbom_timeout" && [ "$sbom_timeout" -gt 0 ] && have timeout; then
		timeout "$sbom_timeout" bash -o pipefail -c "$syft_command | $grype_command" > "$raw" 2> "$err"; rc=$?
	else
		bash -o pipefail -c "$syft_command | $grype_command" > "$raw" 2> "$err"; rc=$?
	fi
	t1=$(date +%s)
	{
		if [ "$rc" = "124" ]; then
			printf 'Result:  Timed out after %ss\n' "$sbom_timeout"
		elif [ "$rc" != "0" ]; then
			printf 'Result:  Failed (exit %s): %s\n' "$rc" "$(tail -n1 "$err" | oneline | cut -c1-200)"
		else
			printf 'Result:  Completed in %ss\n' "$((t1 - t0))"
		fi
		cat "$out.hdr"; echo
		if [ "$rc" = "0" ]; then sbom_format "$raw"; fi
	} > "$out"
	rm -f "$out.hdr"
	eventlog "SBOM scan for $id finished (exit $rc, $((t1 - t0))s)"
}

sbom_format() {
	local raw="$1" rows n lim="$sbom_max_lines" kev=1
	is_true "$sbom_kev_only" || kev=0
	is_uint "$lim" || lim=200
	if head -c1 "$raw" | grep -q '{' && have jq; then
		rows=$(jq -r --argjson kev "$kev" '
			[.matches[]? | select($kev==0 or ((.vulnerability.knownExploited // []) | length > 0))]
			| unique_by([.vulnerability.id, .artifact.name, .artifact.version])
			| sort_by(.vulnerability.id, .artifact.name)[]
			| [.vulnerability.id, (.vulnerability.severity // "Unknown"), .artifact.name, .artifact.version,
			   (if (.vulnerability.fix.versions // []) | length > 0 then (.vulnerability.fix.versions | join(",")) else "not fixed" end),
			   (.artifact.type // ""),
			   ((.vulnerability.knownExploited // [])[0].dateAdded // "-"),
			   ((.vulnerability.knownExploited // [])[0].knownRansomwareCampaignUse // "-" | ascii_downcase)] | @tsv' "$raw" 2>/dev/null)
		if [ -z "$rows" ]; then n=0; else n=$(printf '%s\n' "$rows" | wc -l); fi
		if [ "$kev" = "1" ]; then
			if [ "$n" = "0" ]; then echo "No known exploited vulnerabilities (CISA KEV) found in installed packages."
			else echo "$n known exploited vulnerabilities (CISA KEV) in installed packages:"; fi
		else
			if [ "$n" = "0" ]; then echo "No vulnerabilities found in installed packages."
			else echo "$n vulnerabilities in installed packages:"; fi
		fi
		[ "$n" = "0" ] && return 0
		echo
		{
			printf '%-18s %-10s %-26s %-24s %-26s %-6s %-11s %s\n' VULNERABILITY SEVERITY PACKAGE INSTALLED "FIXED IN" TYPE "KEV ADDED" RANSOMWARE
			printf '%s\n' "$rows" | while IFS=$'\t' read -r a b c d e f g h; do
				printf '%-18s %-10s %-26s %-24s %-26s %-6s %-11s %s\n' "$a" "$b" "$c" "$d" "$e" "$f" "$g" "$h"
			done
		} | { if [ "$lim" -gt 0 ]; then head -n "$((lim + 1))"; else cat; fi; }
		[ "$lim" -gt 0 ] && [ "$n" -gt "$lim" ] && echo "... $((n - lim)) more not shown (sbom_max_lines=$lim)"
		return 0
	fi
	n=$(wc -l < "$raw")
	if [ "$lim" -gt 0 ]; then head -n "$lim" "$raw"; [ "$n" -gt "$lim" ] && echo "... $((n - lim)) more lines not shown"; else cat "$raw"; fi
}

# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------
timeline_logs() {
	local g f
	local globs="$triage_timeline_log_paths"
	[ -n "$globs" ] || globs="/var/log/apache2/*access*log /var/log/httpd/*access*log /var/log/nginx/*access*log
		/var/log/lsws/*access*log /usr/local/lsws/logs/*access*log /usr/local/apache/domlogs/* /usr/local/apache/domlogs/*/*
		/var/www/vhosts/system/*/logs/access*log /var/log/virtualmin/*access*log /home/*/logs/*access*log
		/var/log/apache2/domlogs/* /var/log/tomcat*/localhost_access_log* /opt/*/logs/*access*log"
	for g in $globs; do
		for f in $g; do
			[ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] || continue
			case "$f" in *.gz|*.bz2|*.xz|*.zst|*bytes_log|*error*) continue ;; esac
			printf '%s\n' "$f"
		done
	done | sort -u
}

triage_timeline_for() {
	local path="$1" base="${1##*/}" logs="$2" rows
	[ -s "$logs" ] || return 0
	rows=$(while IFS= read -r lf; do
			tail -n "$triage_timeline_max_lines" -- "$lf" 2>/dev/null | grep -F -- "/$base" | \
				awk -v b="$base" -v lf="$lf" '{
					req=""; if (match($0, /"[A-Z]+ [^ "]+/)) { req=substr($0,RSTART+1,RLENGTH-1) }
					split(req, r, " "); u=r[2]; sub(/[?#].*/, "", u); n=split(u, s, "/");
					if (s[n] != b) next;
					ip=$1; ts=""; if (match($0, /\[[^]]+\]/)) ts=substr($0,RSTART+1,RLENGTH-2);
					st=""; if (match($0, /" [0-9][0-9][0-9] /)) st=substr($0,RSTART+2,3);
					print ts "\t" ip "\t" r[1] "\t" u "\t" st "\t" lf }'
		done < "$logs")
	[ -n "$rows" ] || { echo "  Timeline:  no requests for /$base in $(wc -l < "$logs") access logs"; return 0; }
	printf '%s\n' "$rows" | awk -F'\t' -v max="$triage_timeline_max_rows" '
		{ n++; ip[$2]++; m[$3]++; s[$5]++; if (n==1) first=$1; last=$1; if (n<=max) row[n]=$1 "  " $2 "  " $3 " " $4 "  " $5 "  (" $6 ")" }
		END {
			printf "  Timeline:  %d requests, first %s, last %s\n", n, first, last;
			o=""; c=0; for (k in ip) { if (c<8) o=o (c?", ":"") k "(" ip[k] ")"; c++ } printf "  Sources:   %s%s\n", o, (c>8?", ...":"");
			o=""; for (k in m) o=o (o?", ":"") k "(" m[k] ")"; printf "  Methods:   %s\n", o;
			o=""; for (k in s) o=o (o?", ":"") k "(" s[k] ")"; printf "  Status:    %s\n", o;
			for (i=1;i<=n && i<=max;i++) printf "    %s\n", row[i]
		}'
}

triage_scan() {
	local id="$1" hits="$sessdir/hits.$1" out="$sessdir/triage.$1" fdmap logs cmdmap
	local sig path md5 sha st owner mode inode size mt ct at mtime dir procs
	[ -s "$hits" ] || return 0
	say "collecting triage context"
	mk_tmp fdmap
	find /proc/[0-9]*/fd -maxdepth 1 -type l -printf '%h\t%l\n' 2>/dev/null > "$fdmap"
	mk_tmp cmdmap
	local c pid; local -a parts
	for c in /proc/[0-9]*/cmdline; do
		pid="${c#/proc/}"; pid="${pid%/cmdline}"
		[ "$pid" = "$$" ] && continue
		mapfile -d '' parts < "$c" 2>/dev/null || continue
		[ ${#parts[@]} -gt 0 ] || continue
		printf '%s\t%s\n' "$pid" "${parts[*]}" | tr -d '\n' ; echo
	done > "$cmdmap"
	mk_tmp logs
	is_true "$triage_timeline" && timeline_logs > "$logs"
	: > "$out"
	while IFS=$'\t' read -r sig path md5 sha; do
		{
			echo "$path"
			st=$(stat -c '%U:%G|%a|%i|%s|%y|%z|%x|%Y' -- "$path" 2>/dev/null)
			if [ -n "$st" ]; then
				IFS='|' read -r owner mode inode size mt ct at mtime <<< "$st"
				echo "  Owner:     $owner  mode $mode  inode $inode  size $size"
				echo "  Modified:  ${mt%.*}   Changed: ${ct%.*}   Accessed: ${at%.*}"
				echo "  SHA-256:   $sha"
			fi
			procs=$( { awk -F'\t' -v p="$path" '$2==p{split($1,a,"/"); print a[3]}' "$fdmap"
				awk -F'\t' -v p="$path" 'index($2, p) {print $1}' "$cmdmap"; } | sort -un | head -n 10)
			if [ -n "$procs" ]; then
				for p in $procs; do
					[ -r "/proc/$p/cmdline" ] || continue
					printf '  Process:   pid %s user %s: %s\n' "$p" "$(stat -c %U /proc/"$p" 2>/dev/null)" \
						"$(tr '\0' ' ' < /proc/"$p"/cmdline 2>/dev/null | cut -c1-160)"
				done
			else
				echo "  Process:   none holding or running it"
			fi
			if have ausearch; then
				ausearch -f "$path" -i --format text 2>/dev/null | tail -n 3 | sed 's/^/  Audit:     /'
			fi
			if is_true "$triage_siblings" && [ -n "${mtime:-}" ]; then
				triage_siblings_for "$path" "$mtime" "${owner%%:*}"
			fi
			is_true "$triage_timeline" && triage_timeline_for "$path" "$logs"
			echo
		} >> "$out"
	done < "$hits"
}

triage_siblings_for() {
	local path="$1" mtime="$2" owner="$3" dir lo hi w="$triage_sibling_window" list rows tot
	dir="${path%/*}"; [ -n "$dir" ] || dir="/"
	lo=$((mtime - w)); hi=$((mtime + w))
	rows=$(find "$dir" -maxdepth "$triage_sibling_depth" -type f ! -path "$path" \
		-newermt "@$lo" ! -newermt "@$hi" -printf '%TY-%Tm-%Td %TH:%TM  %u  %p\n' 2>/dev/null | sort | head -n "$triage_sibling_max")
	if [ -n "$rows" ]; then
		echo "  Siblings modified within ${w}s of the hit:"
		printf '%s\n' "$rows" | sed 's/^/    /'
	fi
	mk_tmp list
	find "$dir" -maxdepth "$triage_sibling_depth" -type f -printf '%u\t%p\n' 2>/dev/null | head -n 5000 > "$list"
	tot=$(wc -l < "$list")
	[ "$tot" -ge 20 ] || return 0
	rows=$(awk -F'\t' -v tot="$tot" -v pct="$triage_owner_pct" 'NR==FNR{c[$1]++; next} (c[$1]*100/tot) < pct {print "    " $1 "  " $2}' "$list" "$list" | head -n "$triage_sibling_max")
	if [ -n "$rows" ]; then
		echo "  Files owned by owners uncommon in this tree (<${triage_owner_pct}% of $tot files):"
		printf '%s\n' "$rows"
	fi
}

# ---------------------------------------------------------------------------
# reports
# ---------------------------------------------------------------------------
fmt_elapsed() { local s="$1"; if [ "$s" -ge 3600 ]; then printf '%dh%dm%ds' $((s/3600)) $((s%3600/60)) $((s%60)); elif [ "$s" -ge 60 ]; then printf '%dm%ds' $((s/60)) $((s%60)); else printf '%ss' "$s"; fi; }

report_text() {
	local id="$1" hits="$sessdir/hits.$1" vt="$sessdir/vt.$1" n started completed
	n=$(wc -l < "$hits" 2>/dev/null || echo 0)
	started=$(meta_get "$id" started); completed=$(meta_get "$id" completed)
	cat <<-HDR
	HOST:      $(meta_get "$id" host)
	SCAN ID:   $id
	STARTED:   $(date -d "@$started" '+%b %d %Y %H:%M:%S %z' 2>/dev/null)
	COMPLETED: $(date -d "@$completed" '+%b %d %Y %H:%M:%S %z' 2>/dev/null)
	ELAPSED:   $(fmt_elapsed $((completed - started)))
	HDR
	[ -n "$(meta_get "$id" followup_of)" ] && echo "FOLLOW-UP: full scan after hits in scan $(meta_get "$id" followup_of)"
	echo
	echo "PATH:      $(meta_get "$id" paths)"
	echo "RANGE:     $( [ "$(meta_get "$id" days)" -gt 0 ] 2>/dev/null && echo "$(meta_get "$id" days) days" || echo all)"
	echo "FILES:     $(meta_get "$id" files)"
	echo "HITS:      $n"
	echo "ENGINES:   $(meta_get "$id" engines)"
	if [ "$n" -gt 0 ]; then
		echo "BY TYPE:   $(cut -f1 "$hits" | sed -n 's/^{\([^}]*\)}.*/\1/p' | sort | uniq -c | awk '{printf "%s%s(%d)", (NR>1?", ":""), $2, $1}')"
	fi
	echo
	if [ "$n" -eq 0 ]; then
		echo "No malicious files detected."
	else
		echo "$n malicious file$([ "$n" -gt 1 ] && echo s) detected:"
		echo
		if is_true "$report_group_hits"; then
			echo "HITS BY SIGNATURE:"
			echo
			awk -F'\t' -v vtf="$vt" '
				BEGIN { while ((getline l < vtf) > 0) { split(l, v, "\t"); vt[v[1]]=l } }
				{ sig[NR]=$1; path[NR]=$2; md5[NR]=$3; cnt[$1]++ }
				END {
					for (i=1; i<=NR; i++) {
						if (sig[i] != ps) { if (i>1) print ""; printf "%s  [%d file%s]\n", sig[i], cnt[sig[i]], (cnt[sig[i]]>1?"s":""); ps=sig[i]; ph=""; k=0 }
						if (md5[i] != ph) {
							if (ph != "") print "";
							print "MD5 Hash: " md5[i]
							if (md5[i] in vt) {
								split(vt[md5[i]], v, "\t")
								if (v[2]=="ok") {
									printf "VirusTotal: %d/%d engines flag malicious", v[3], v[5]
									if (v[4]>0) printf ", %d suspicious", v[4]
									if (v[6]!="") printf " (%s)", v[6]
									print ""
									if (v[7]!="") print "VirusTotal Detections: " v[7]
									print "VirusTotal Report URL:  https://www.virustotal.com/gui/file/" md5[i]
								} else if (v[2]=="notfound") print "VirusTotal: not found (hash unknown to VirusTotal)"
								else if (v[2]=="notchecked") print "VirusTotal: not checked (" v[7] ")"
								else print "VirusTotal: lookup failed (" v[7] ")"
							}
							print ""; ph=md5[i]; k=0
						}
						printf "File %d: %s\n", ++k, path[i]
					}
				}' "$hits"
		else
			echo "FILE HIT LIST:"
			awk -F'\t' '{print $1 " : " $2}' "$hits"
		fi
		if [ -s "$sessdir/triage.$id" ]; then
			echo; echo
			echo "TRIAGE CONTEXT:"
			echo
			cat "$sessdir/triage.$id"
		fi
	fi
	if [ -s "$sessdir/sbom.$id" ]; then
		echo; echo
		if is_true "$sbom_kev_only"; then echo "SBOM VULNERABILITY SCAN (CISA KNOWN EXPLOITED VULNERABILITIES):"
		else echo "SBOM VULNERABILITY SCAN:"; fi
		[ -n "$(meta_get "$id" sbom_from)" ] && echo "(results reused from scan $(meta_get "$id" sbom_from))"
		echo
		cat "$sessdir/sbom.$id"
	fi
	echo
	echo "==============================================="
	echo "$MDNG_NAME v$MDNG_VERSION (maldetect-ng, GPL v2)"
}

report_json() {
	local id="$1" out="$2" mf
	have jq || return 1
	mf="$sessdir/meta.$id"
	jq -n \
		--rawfile meta "$mf" \
		--rawfile hits "$sessdir/hits.$id" \
		--rawfile vt <(cat "$sessdir/vt.$id" 2>/dev/null) \
		--rawfile sbom <(cat "$sessdir/sbom.$id" 2>/dev/null) \
		--rawfile triage <(cat "$sessdir/triage.$id" 2>/dev/null) \
		--arg id "$id" --arg ver "$MDNG_VERSION" '
		def tsv: split("\n") | map(select(length>0) | split("\t"));
		($meta | tsv | map({key: .[0], value: (.[1:] | join("\t"))}) | from_entries) as $m
		| ($vt | tsv | map({key: .[0], value: {status: .[1], malicious: ((.[2] // "") | tonumber? // null),
			suspicious: ((.[3] // "") | tonumber? // null), total: ((.[4] // "") | tonumber? // null),
			label: (.[5] // ""), detections: ((.[6] // "") | if . == "" then [] else split(", ") end),
			url: ("https://www.virustotal.com/gui/file/" + .[0])}}) | from_entries) as $v
		| ($hits | tsv | map({signature: .[0], path: .[1], md5: .[2], sha256: .[3]})) as $h
		| ($triage | split("\n\n") | map(select(length>0) | split("\n") | {path: .[0], lines: (.[1:] | map(sub("^ +"; "")))})) as $t
		| {
			tool: "maldetect-ng-standalone", version: $ver,
			reports: [{
				scan_id: $id, host: $m.host, started: ($m.started | tonumber), completed: ($m.completed | tonumber),
				paths: $m.paths, files: ($m.files | tonumber), engines: $m.engines, followup_of: ($m.followup_of // null),
				hit_count: ($h | length),
				hits: $h,
				groups: {
					by_signature: ($h | group_by(.signature) | map({signature: .[0].signature, count: length,
						hashes: (group_by(.md5) | map({md5: .[0].md5, sha256: .[0].sha256, virustotal: ($v[.[0].md5] // null), files: map(.path)}))})),
					by_hash: ($h | group_by(.md5) | map({md5: .[0].md5, sha256: .[0].sha256, count: length,
						signatures: (map(.signature) | unique), virustotal: ($v[.[0].md5] // null), files: map(.path)}))
				},
				triage: {files: $t},
				sbom: (if $sbom == "" then null else {text: $sbom, reused_from: ($m.sbom_from // null)} end)
			}]
		}' > "$out"
}

write_reports() {
	local id="$1"
	report_text "$id" > "$sessdir/report.$id.txt"
	if is_true "$report_json"; then
		report_json "$id" "$sessdir/report.$id.json" || rm -f "$sessdir/report.$id.json"
	fi
}

send_alert() {
	local id="$1" subj
	is_true "$email_alert" && [ -n "$email_addr" ] || return 0
	subj="$email_subj $(meta_get "$id" host)"
	[ -n "$(meta_get "$id" followup_of)" ] && subj="Full Scan - $subj"
	if have mail; then
		local -a rcpt; IFS=', ' read -r -a rcpt <<< "$email_addr"
		mail -s "$subj" "${rcpt[@]}" < "$sessdir/report.$id.txt"
	elif have sendmail; then
		{ printf 'To: %s\nSubject: %s\n\n' "$email_addr" "$subj"; cat "$sessdir/report.$id.txt"; } | sendmail -t
	else
		warn "email_alert set but neither mail nor sendmail is installed"; return 1
	fi
	eventlog "alert for $id sent to $email_addr"
}

# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------
cmd_scan() {
	local id list raw t0 nfiles engines="" p nhits covers_root=0
	local -a paths=()
	for p in "$@"; do
		[ -e "$p" ] || { warn "path not found: $p"; continue; }
		p=$(readlink -f -- "$p")
		paths+=("$p")
		[ "$p" = "/" ] && covers_root=1
	done
	[ ${#paths[@]} -gt 0 ] || die "nothing to scan"

	forge_maybe_update

	id=$(new_scanid); t0=$(date +%s)
	meta_set "$id" host "$(hostname_s)"
	meta_set "$id" started "$t0"
	meta_set "$id" paths "${paths[*]}"
	meta_set "$id" days "${scan_days:-0}"
	[ -n "${MDNG_FOLLOWUP:-}" ] && meta_set "$id" followup_of "$MDNG_FOLLOWUP"
	eventlog "scan $id started: ${paths[*]}"
	say "scan $id: building file list for ${paths[*]}"

	mk_tmp list; mk_tmp raw
	build_filelist "$list" "${paths[@]}"
	nfiles=$(wc -l < "$list")
	meta_set "$id" files "$nfiles"
	say "scan $id: $nfiles files"

	if [ "$nfiles" -gt 0 ]; then
		run_hash_sigs "$list" "$raw"
		[ -s "$raw" ] && engines="hash"
		run_clamav "$list" "$raw"
		case "$scan_clamav" in 0|no|false|off) ;; *) have clamscan && engines="$engines clamav" ;; esac
		run_yara "$list" "$raw"
		[ -n "$(yara_engine)" ] && [ -n "$(yara_rule_files)" ] && engines="$engines yara($(yara_rule_files | sed 's#.*/##' | paste -sd, -))"
	fi
	meta_set "$id" engines "$(printf '%s' "${engines# }" | sed 's/^$/none/')"
	finalize_hits "$raw" "$sessdir/hits.$id"
	nhits=$(wc -l < "$sessdir/hits.$id")
	meta_set "$id" hits "$nhits"

	if [ "$nhits" -gt 0 ]; then
		is_true "$vt_lookup" && vt_lookup_scan "$id"
		is_true "$triage_context" && triage_scan "$id"
		if [ -n "${MDNG_FOLLOWUP:-}" ] && [ -s "$sessdir/sbom.$MDNG_FOLLOWUP" ]; then
			cp -f "$sessdir/sbom.$MDNG_FOLLOWUP" "$sessdir/sbom.$id"; meta_set "$id" sbom_from "$MDNG_FOLLOWUP"
		elif is_true "$sbom_scan_on_hit"; then
			sbom_scan "$id"
		fi
	fi
	meta_set "$id" completed "$(date +%s)"
	write_reports "$id"
	eventlog "scan $id completed: $nfiles files, $nhits hits"
	[ "$nhits" -gt 0 ] && send_alert "$id"
	[ "$QUIET" = "1" ] || cat "$sessdir/report.$id.txt"
	say ""
	say "report: $sessdir/report.$id.txt$( [ -f "$sessdir/report.$id.json" ] && echo " (json: $sessdir/report.$id.json)")"

	if [ "$nhits" -gt 0 ] && is_true "$full_scan_on_hit" && [ -z "${MDNG_FOLLOWUP:-}" ] && \
		[ -z "${MDNG_HOOK:-}" ] && [ "$covers_root" = "0" ]; then
		say "hits found: starting full scan of / (full_scan_on_hit=1)"
		eventlog "scan $id: starting follow-up full scan of /"
		MDNG_FOLLOWUP="$id" "$MDNG_SELF" "${PASS_OPTS[@]}" -a /
	fi
	[ "$nhits" -gt 0 ] && return 2
	return 0
}

cmd_vt() {
	local id; id=$(resolve_scanid "$1")
	[ -s "$sessdir/hits.$id" ] || { say "scan $id has no hits"; return 0; }
	vt_lookup_scan "$id" || return 1
	write_reports "$id"
	cat "$sessdir/report.$id.txt"
}

cmd_report() {
	local id; id=$(resolve_scanid "$1")
	if [ "$2" = "json" ]; then
		[ -f "$sessdir/report.$id.json" ] || report_json "$id" "$sessdir/report.$id.json" || die "JSON report needs jq"
		cat "$sessdir/report.$id.json"
	else
		[ -f "$sessdir/report.$id.txt" ] || write_reports "$id"
		cat "$sessdir/report.$id.txt"
	fi
}

cmd_list() {
	local f id
	printf '%-22s %-20s %8s %6s  %s\n' "SCAN ID" "STARTED" FILES HITS PATH
	ls -1tr "$sessdir" 2>/dev/null | sed -n 's/^meta\.//p' | while IFS= read -r id; do
		printf '%-22s %-20s %8s %6s  %s\n' "$id" "$(date -d "@$(meta_get "$id" started)" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" \
			"$(meta_get "$id" files)" "$(meta_get "$id" hits)" "$(meta_get "$id" paths)"
	done
}

cmd_status() {
	echo "$MDNG_NAME v$MDNG_VERSION"
	echo "state dir:     $statedir"
	echo "config:        ${CONF_FILE:-none}"
	echo "yara engine:   $(yara_engine || true)$(have yara && echo " $(yara --version 2>/dev/null)")"
	echo "forge rules:   $(cat "$(forge_dir)/VERSION" 2>/dev/null || echo 'not installed') (enabled: $scan_yara_forge, tier: $scan_yara_forge_tier)"
	echo "yara rules:    $(yara_rule_files | paste -sd' ' -)"
	echo "clamav:        $(have clamscan && echo yes || echo no) (scan_clamav=$scan_clamav)"
	echo "jq/curl:       $(have jq && echo jq) $(have curl && echo curl)"
	echo "virustotal:    vt_lookup=$vt_lookup key=$([ -n "$vt_api_key" ] && echo set || echo unset)"
	echo "sbom:          sbom_scan_on_hit=$sbom_scan_on_hit syft=$(have syft && echo yes || echo no) grype=$(have grype && echo yes || echo no)"
	echo "full scan:     full_scan_on_hit=$full_scan_on_hit"
	echo "triage:        context=$triage_context siblings=$triage_siblings timeline=$triage_timeline"
}

usage() {
	cat <<'USAGE'
maldetect-ng standalone: single-file malware scanner with the maldetect-ng additions

usage: maldetect-ng-standalone.sh [options] COMMAND

commands:
  -a, --scan PATH...            scan paths (exit 0 clean, 2 hits, 1 error)
  -u, --update-yara-forge       download or update the configured YARA Forge tier
      --force                   with -u: re-download even if current
  -e, --report [SCANID|latest]  print a scan report (--json for JSON)
      --vt-lookup [SCANID|latest]  add VirusTotal hash results to a scan report
  -l, --list                    list scans
  -s, --status                  show engines, rules and settings
  -h, --help | -v, --version

options:
  -c, --config FILE             config file (default /etc/maldetect-ng.conf, then STATEDIR/conf)
  -co, --config-option K=V,...  override settings for this run
  -r, --days N                  only files changed in the last N days
  -q, --quiet                   print no report, only errors
      --json                    with -e: print the JSON report

examples:
  maldetect-ng-standalone.sh -u
  maldetect-ng-standalone.sh -co scan_yara_forge_tier=extended -u --force
  maldetect-ng-standalone.sh -co vt_lookup=1,vt_api_key=KEY -a /home/*/public_html
  maldetect-ng-standalone.sh -co full_scan_on_hit=1,sbom_scan_on_hit=1 -a /var/www
  maldetect-ng-standalone.sh --vt-lookup latest

Settings: run with -s, and see the defaults at the top of the script.
Only hashes are ever sent to VirusTotal; files are never uploaded.
USAGE
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
main() {
	local cmd="" arg="" force=0 fmt=text days="" i
	local -a co=() scanpaths=()
	CONF_FILE=""
	PASS_OPTS=()
	set_defaults

	while [ $# -gt 0 ]; do
		case "$1" in
			-a|--scan|--scan-all) cmd=scan; shift; while [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; do scanpaths+=("$1"); shift; done; continue ;;
			-u|--update-yara-forge|--update) cmd=update ;;
			--force) force=1 ;;
			-e|--report) cmd=report; if [ -n "${2:-}" ] && [ "${2#-}" = "$2" ]; then arg="$2"; shift; fi ;;
			--vt-lookup) cmd=vt; if [ -n "${2:-}" ] && [ "${2#-}" = "$2" ]; then arg="$2"; shift; fi ;;
			--json) fmt=json ;;
			-l|--list) cmd=list ;;
			-s|--status) cmd=status ;;
			-c|--config) [ -n "${2:-}" ] || die "$1 needs a file"; CONF_FILE="$2"; PASS_OPTS+=(-c "$2"); shift ;;
			-co|--config-option) [ -n "${2:-}" ] || die "$1 needs key=value"; co+=("$2"); PASS_OPTS+=(-co "$2"); shift ;;
			-r|--days) is_uint "${2:-}" || die "$1 needs a number"; days="$2"; PASS_OPTS+=(-r "$2"); shift ;;
			-q|--quiet) QUIET=1; PASS_OPTS+=(-q) ;;
			-h|--help) usage; exit 0 ;;
			-v|--version) echo "$MDNG_NAME v$MDNG_VERSION"; exit 0 ;;
			*) die "unknown option: $1 (see --help)" ;;
		esac
		shift
	done

	if [ -n "$CONF_FILE" ]; then
		[ -r "$CONF_FILE" ] || die "cannot read config $CONF_FILE"
		load_config "$CONF_FILE"
	elif [ -r /etc/maldetect-ng.conf ]; then
		CONF_FILE=/etc/maldetect-ng.conf; load_config "$CONF_FILE"
	elif [ -r "$statedir/conf" ]; then
		CONF_FILE="$statedir/conf"; load_config "$CONF_FILE"
	fi
	for i in "${co[@]}"; do apply_co "$i"; done
	[ -n "$days" ] && scan_days="$days"

	sessdir="$statedir/sess"
	mkdir -p "$sessdir" "$statedir/sigs" || die "cannot create $statedir"
	chmod 700 "$statedir" 2>/dev/null

	case "$cmd" in
		scan) cmd_scan "${scanpaths[@]}" ;;
		update) forge_update "$force" ;;
		report) cmd_report "$arg" "$fmt" ;;
		vt) cmd_vt "$arg" ;;
		list) cmd_list ;;
		status) cmd_status ;;
		*) usage; exit 1 ;;
	esac
}

main "$@"

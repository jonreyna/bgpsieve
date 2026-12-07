# Intentional Deviations from C `bgpq3` and `bgpq4`

`bgpsieve` is continuously diff-tested against the reference C binaries for
`bgpq3` v0.1.38 (`798970e`), `bgpq4` 1.17 (`4eba2c3`), and Debian stable's
`bgpq4` 1.12 (`95d3a4c`). Every case where `bgpsieve` intentionally differs from
a reference C binary is listed below and verified by a dedicated test in
`internal/oracle/`.

## Deviations from C `bgpq3` v0.1.38

| ID | Summary | Reason | Verifying Test |
|---|---|---|---|
| `BGPQ3-1` | `AS65535` in Juniper, Nokia, and Huawei AS-path generation | C `bgpq3` crashes or mis-indexes on `AS65535` due to an upstream `/65535` typo. `bgpsieve` handles `AS65535` cleanly. | `TestIntentionalCBugFixes/bug1_as65535_no_crash` |
| `BGPQ3-2` | `-F` custom format trailing `\n` | C `bgpq3` reads before the format pointer and emits a spurious blank line when the format ends with `\n`. `bgpsieve` renders the format string literally. | `TestIntentionalCBugFixes/bug2_custom_format_trailing_newline` |
| `BGPQ3-3` | Single-length RPSL prefix range `^n` | C `bgpq3` leaves `max` uninitialized on single-length ranges such as `192.0.2.0/24^25`. `bgpsieve` expands exact `/25` prefixes cleanly. | `TestIntentionalCBugFixes/bug3_single_length_range` |
| `BGPQ3-7` | Cisco and Huawei `-f 0` with a single ASN | C `bgpq3` emits a spurious `deny .*` line after a valid single-ASN `-f 0` list. `bgpsieve` omits the spurious deny. | `TestIntentionalCBugFixes/bug7_cisco_and_huawei_f0_single_asn` |
| `BGPQ3-8` | Cisco IOS extended ACL `/32` host mask | C `bgpq3` prints `host 0.0.0.0` for `/32` prefixes in `-E`. `bgpsieve` emits the correct `host 255.255.255.255`. | `TestIntentionalCBugFixes/bug8_cisco_eacl_host32_netmask` |
| `BGPQ3-9` | Leading-zero IPv4 octets in RADB (for example `010.0.0.0/24`) | C `bgpq3` parses leading-zero octets as octal (`8.0.0.0/24`). `bgpsieve` parses them as decimal (`10.0.0.0/24`). | `TestIntentionalCBugFixes/bug9_leading_zero_ipv4_decimal` |
| `BGPQ3-15` | Nokia SR OS classic `-NG` trailing `exit`/`commit` | C `bgpq3` omits the closing `exit` and `commit` lines in `-NG`. `bgpsieve` closes the transaction cleanly by default (configurable via `NokiaOASPathOmitCommit`). | `TestIntentionalCBugFixes/bug15_nokia_classic_oaspath_commit` |
| `BGPQ3-16` | Mixed-AF (`-x`) IPv6 RPSL prefix ranges | C `bgpq3` passes `maxlen=0` to `sx_prefix_range_parse` for IPv6 ranges under `-x`, silently dropping them. `bgpsieve` expands and renders them. | `TestIntentionalCBugFixes/mixed_af_ipv6_prefix_range_not_dropped` |

## Deviations from C `bgpq4` 1.17

| ID | Summary | Reason | Verifying Test |
|---|---|---|---|
| `BGPQ4-1` | Juniper `-M` `\n` escape sequence | Upstream `bgpq4` `main.c` checks `*(mc + 1) == '\n'` instead of `'n'`, rejecting valid `\n` escapes in `-M`. `bgpsieve` interprets `\n`, `\r`, `\t`, and `\\` consistently across all personalities. | `TestIntentionalBgpq4Deviations/juniper_match_newline_escape` |
| `BGPQ4-2` | Arista AS-path generation (`-e -f`, `-e -G`) | Upstream `bgpq4` turns on prefix-list sequence numbers for `-e` and then refuses them outside prefix-list mode, so every Arista AS-path request fails. `bgpsieve` adds sequence numbers for Arista only in prefix modes; an explicit `-s` with an AS-path mode is still rejected. | `TestIntentionalBgpq4Deviations/arista_as_path_without_sequence` |

## Native mode

`bgpsieve`'s own personality (`--compat native`, the default) fixes a few C
behaviors that `bgpq3` and `bgpq4` modes keep for byte-for-byte parity. Run
`bgpsieve --compat bgpq3` or `--compat bgpq4` (or call it through a `bgpq3` or
`bgpq4` symlink) to get the C output.

| ID | Summary | Reason | Verifying Test |
|---|---|---|---|
| `NATIVE-1` | Cisco IOS and Arista EOS `-f 0` regex | C `bgpq3` writes `^.*(100\|200)$`, which also matches a path whose origin only ends in a listed ASN, such as AS1100. Native mode writes `^([0-9]+_)*(100\|200)$` (`[0-9.]+` with `-D`), the form Cisco IOS XR output already uses. | `TestNativeModeDeviations/cisco_arista_f0_matches_whole_asns` |
| `NATIVE-2` | Huawei XPL `as-path-list` comma | C `bgpq4` 1.17 prints a comma after the list name when the peer ASN isn't in the set (`xpl as-path-list NN,`). Native mode leaves it out. Native mode also accepts `-u -f 0`, which matches any path whose origin is in the set (`^.*_(`), where `bgpq4` refuses `-f 0`. | `TestNativeModeDeviations/huawei_xpl_as_path_list_without_stray_comma` |
| `NATIVE-3` | 32-bit ASNs by default | C `bgpq3` folds 32-bit ASNs into AS23456 unless `-3` is given, which drops 32-bit customers from filters for vendors such as Arista, Huawei XPL, MikroTik, and Nokia SR Linux that `bgpq3` never supported. Native mode always keeps them, as `bgpq4` does, and `-3` has no effect. | `TestNativeModeDeviations/asn32_by_default` |
| `NATIVE-4` | `-n2` and `-H <asn>` rejected | In `bgpq4`, `-n2` selects Nokia SR Linux and `-H` takes an ASN. In native mode they would quietly read as `-n -2` (SR OS MD-CLI, allow AS23456) and as `-H` (hyper-aggregation) with the ASN as an object. Native mode fails with a message naming `--vendor nokia-srl` or `--compat bgpq4`; `-2n` still works. | `TestNativeModeDeviations/bgpq4_only_flag_forms_rejected` |
| `NATIVE-5` | Options after objects (all modes) | glibc's `getopt` moves options written after the objects to the front, so `bgpq4 AS-FOO -J` works. `bgpsieve` stops at the first object in every mode, so `-J` there is read as an object and rejected. | `TestNativeModeDeviations/arguments_after_first_object_not_permuted` |

## Deviations from Debian Stable `bgpq4` 1.12 (targeting `1.17`)

`bgpsieve` in `bgpq4` compatibility mode targets `bgpq4` 1.17 byte-for-byte.
The following four formatting and validation fixes landed upstream between 1.12
and 1.17 and are adopted by `bgpsieve`:

| ID | Summary | Reason | Verifying Test |
|---|---|---|---|
| `BGPQ4-112-1` | Arista `-e` indentation (3 spaces vs 4 spaces) | Upstream `bgpq4` commit `20673db` changed Arista `seq` indent from 4 spaces (1.12) to 3 spaces (1.17). | `TestBgpq4v112Oracle/v112_vs_v117_documented_fixes` |
| `BGPQ4-112-2` | MikroTik v7 `-AK7` spacing before `rule=` | Upstream `bgpq4` commit `44e9773` removed the duplicate space before `rule=` in 1.17. | `TestBgpq4v112Oracle/v112_vs_v117_documented_fixes` |
| `BGPQ4-112-3` | Cisco IOS XR `-Xf` absent peer ASN stray comma | Upstream `bgpq4` commit `0a83c75` removed the stray leading comma in 1.17. | `TestBgpq4v112Oracle/v112_vs_v117_documented_fixes` |
| `BGPQ4-112-4` | Arista IPv6 extended ACL (`-eE6`) rejected | Upstream `bgpq4` commit `60a3b3d` forbids `-e -E -6` in 1.17. | `TestBgpq4v112Oracle/v112_vs_v117_documented_fixes` |

# Audit: implementation against the requirements

Audit of the v2 deliverable against [SPEC.md](SPEC.md), requirement by requirement.
For each: where it is implemented, which tests prove it, and the verdict. Limits and deviations
are stated, not hidden.

* Date: 2026-12-02 · Version 2.0.0
* Test suite: 208 tests, all passing on Python 3.13 and 3.15 (hub + client; 3.15 tested with
  3.15.0b4); client, deployment and cleanup tests (74) also passing on **Python 3.8** (oldest
  supported client, Ubuntu 20.04). Shell scripts clean under `shellcheck -S warning`.
* Continuous integration (`.github/workflows/tests.yml`) runs the suite on Python 3.10, 3.12,
  3.13 and 3.15, the client tests on 3.8, and shellcheck, on every push and pull request.
* Test files: `test_hub.py` (H), `test_core.py` (C), `test_cve.py` (V), `test_client_logs.py` (L),
  `test_e2e_agent.py` (E), `test_deploy.py` (D), `test_cleanup.py` (K), `test_repo_hygiene.py` (R).

Verdicts: ✅ met · ⚠️ met with a stated limit.

## Functional

| id | implementation | evidence | verdict |
|---|---|---|---|
| F1 push every 15 min: OS/kernel, packages + sources, metrics, ports, containers, reduced logs | `client/vc-agent` collectors, `build_report`, timer `OnCalendar=*:0/15`; schema `vigicortex/models.py` | E `test_enroll_report_and_findings`, `test_report_always_valid_against_hub_schema`, `test_second_run_skips_inventory…`, `test_hub_wants_inventory_resend`; L `test_systemd_units_are_hardened` | ✅ |
| F2 who is exposed to CVE-X / who has P < V, from pushed data only | `cve/store.py` `who_is_affected`, `package_query`; API `/cve/{id}`, `/query/package`; `vcctl cve|pkg`; portal CVE page | H `test_who_is_affected_by_a_cve`, `test_package_query_and_watch`, `test_vcctl_end_to_end` | ✅ |
| F3 watches re-evaluated each cycle | `analysis.evaluate_watches` in `scheduler.run_cycle` | H `test_package_query_and_watch` | ✅ |
| F4 Debian tracker by source, Ubuntu OVAL by binary, unsupported ≠ clean | `cve/feeds.py`, `cve/match.py`, `cve/store.py`; `coverage` findings | H `test_who_is_affected_by_a_cve`, `test_ubuntu_oval_matching_by_binary_package`, `test_unsupported_os_is_never_reported_clean`, `test_inventory_change_creates_and_resolves_cve_finding`; V all | ✅ |
| F5 deterministic log rules + novelty/spikes | `vigicortex/logs.py` (12 rules incl. web probes and HTTP 4xx/5xx floods, SSH success after brute force), `analysis.health_findings` (container restart loops) | C `test_ssh_*`, `test_kernel_and_service_rules`, `test_rule_ignores_wrong_source`, `test_web_error_flood_rules`, `test_novel_error_after_baseline`, `test_no_novelty_without_baseline`, `test_error_spike`; H `test_container_restart_loop_is_a_finding`; L `test_access_log_flood_is_one_template` | ✅ |
| F6 unified findings: dedup, severity, ack, mute, auto-resolve, audit | `findings.py`, API actions, `audit` table | C `test_finding_dedup_escalation_and_mute`; H `test_audit_trail_records_admin_actions`, `test_agent_scope_cannot_change_findings` | ⚠️ no per-finding event history table: a finding keeps first/last seen, occurrences, ack note and notes; who did what is in the audit trail |
| F7 immediate deterministic alerts (ntfy, e-mail incl. 465/critical recipients, Matrix, signed webhook) + daily digest | `notify.py`, `digest.py`, `scheduler.run_daily` | C `test_notify_dispatch_retries_until_accepted`, `test_webhook_is_signed`, `test_daily_job_runs_end_to_end` | ✅ |
| F8 agent-agnostic: read API, notes/digests write-back, CLI; LLM never gates | scopes `read<agent<admin` in `app_admin.py`; `vcctl` | H `test_token_scopes`, `test_agent_scope_cannot_change_findings`, `test_vcctl_end_to_end` | ✅ |
| F9 portal: fleet, host, findings, CVE/package query, watches, enrollment, digests, status | `app_admin.py` pages, `web/templates/*` | H `test_portal_pages_and_csp` | ✅ |
| F10 hygiene both sides | hub `hygiene.py` (retention purge, quick_check, VACUUM, WAL checkpoint, rotated 0600 backups, self-checks, per-host log cap); client: no raw log stored, cursor pruning, self-checks, `uninstall` | C `test_purge_retention_and_ports_expiry`, `test_backup_is_consistent_private_and_rotated`, `test_hub_self_checks_report_missing_setup`, `test_row_cap_per_host`; L `test_file_cursors_are_pruned`, `test_reducer_filters_and_caps` | ✅ |
| F11 SSH deploy, one credential prompt, optional restricted key | `client/vc-deploy`, `client/vc-deploy-helper` | D all (askpass never in argv/env, codes in files, host keys strict, sudoers content, forced command, signature verified with real `ssh-keygen`) | ⚠️ sudoers has four lines (one per allowed argument) instead of one wildcard line: stricter, by choice. Not tested against a live sshd (fake `ssh`) |
| F12 v1 cleanup, dry run by default; `v2` branch only | `deploy/cleanup/cleanup-v1.sh`, `vc-deploy cleanup-v1` | K all (dry run changes nothing, confirmation, backup 0600, operator.env/secrets kept, v2 units untouched, `--keep-data`); D `test_cleanup_v1_over_ssh_is_dry_run_unless_apply` | ⚠️ written from the v1 repository's install scripts; run the dry run on your machines first and read its list |
| F15 reliable, preflighted deployment and disk-space guards | agent `preflight()` / `cmd_install` (preflight → local install → enroll → first report), `space_problems`, `writable_problems`; `vc-deploy` (admin check, temp-dir choice by free space, remote preflight before any code, per-host isolation, `explain`), atomic verified `upgrade`; `install-hub.sh` preflight; hub `feeds.sync_all` (512 MB guard, data-dir downloads), `hygiene.backup` (space check, no partial file) | L `test_preflight_*` (incl. `test_preflight_lists_all_partitions_and_marks_targets`), `test_disks_cover_every_partition_including_odd_root`, `test_mount_point_resolution`, `test_full_install_order_and_files`, `test_install_aborts_on_failed_preflight_without_enrolling`, `test_local_failure_happens_before_enrollment`, `test_install_reports_a_failed_first_report`, `test_install_refuses_full_disk_before_enrolling`, `test_run_survives_unwritable_state`; D `test_failed_preflight_requests_no_code_and_installs_nothing`, `test_preflight_mode_needs_no_admin_token…`, `test_bad_admin_token_stops_before_any_host`, `test_temp_dir_fallback_and_full_disks`, `test_remote_temp_script_really_selects_by_free_space`, `test_upgrade_script_really_is_atomic_and_verified`, `test_explain_common_failures`; V `test_sync_refuses_when_disk_is_low…`, `test_sync_downloads_into_data_dir_not_tmp`; C `test_backup_skipped_on_low_disk…` | ⚠️ checks executed for real in sandboxes and with simulated `df`/`ssh`/`systemctl`; not yet on your hosts |
| F16 internal network without DNS: private TLS by IP, portal via SSH tunnel, deployment from the hub | `deploy/make-tls.sh` (CA + leaf by IP, renew keeps the CA, input validation), `install-hub.sh --tls-ip` (hub.env, subnet allow-list, `deploy.env`), hub `hub:tls` expiry finding, `/healthz` filtered like enroll/report, `vc-deploy` reads `deploy.env`, `--jump`, refuses `setup-key` on the hub, warns on agent forwarding | `test_tls.py` (real TLS handshake with the generated CA, wrong CA refused, renewal transparent for clients, expiry finding), H `test_healthz_obeys_ingest_allowlist`, D `test_jump_host_and_hub_defaults`, `test_on_hub_guards` | ⚠️ `install-hub.sh --tls-ip` itself not run end-to-end here (no systemd); `make-tls.sh` and the TLS serving path are |
| F17 agent-first alerts | `vigicortex/agent_alerts.py` (grace, pending, messages, facts block, coverage), `notify.dispatch_pending` (hold then raw fallback, 5-min retry backoff), `notify.dispatch_agent_messages`, API `/api/v1/agent/{pending,notify,messages}`, `vcctl agent …`, scheduler tick-level dispatch (≈20 s instead of the 15-min cycle), `hub:agent-silent`, agent digest replaces the deterministic one when present, schema v2 with migration, `VC_ADMIN_ALLOW_CIDRS` for a remote agent, ntfy UTF-8 titles/Markdown/size cap | `tests/test_agent_alerts.py` (14 tests: hold and raw fallback per severity, facts + priority not controllable by the agent, escalation, refusals and scopes, rate limit, retry backoff, silence finding, digest deferral, migration v1→v2, vcctl end-to-end, admin allow-list, ntfy accents) | ✅ |
| F13 MIT, no site data, env-only configuration | `LICENSE`, `config.py`, `deploy/hub.env.example` | R all (no public IP, real mail, secret, owner name); C `test_config_validation` | ✅ |
| F14 log sources: system logs, all Docker containers, custom per-client sources | `JournalSource`, `FileSource`, `DockerAPI`/`read_docker`, `[log:<name>]` sections, `vc-agent logs add|list|remove|test`, `vc-deploy --log` | L `test_journal_*`, `test_file_*`, `test_docker_*`, `test_custom_*`, `test_system_files_used_only_without_journal`, `test_logs_add_list_remove_cli`, `test_install_log_spec` | ✅ |

## Non-functional

| id | evidence | verdict |
|---|---|---|
| N1 light | hub: one process + SQLite, streamed feeds (V `test_json_stream_*`); client: one stdlib file, measured **21 MB RSS / 0.25 s** for a 1 049-package host, unit capped at `MemoryMax=64M`, `CPUQuota=25%` | ✅ |
| N2 simple | `deploy/install-hub.sh` (one command, re-runnable), `vc-agent install` / `vc-deploy install` | ⚠️ the installed package was smoke-tested (`pip install .`, `vigicortex-hub init/set-password/serve`, `vcctl`); the script itself only in `--dry-run` here (no systemd in this environment) |
| N3 offline tests | the whole suite runs without network (fake journalctl, ssh, Docker daemon, admin API; fixtures for feeds) | ✅ |

## Security

| id | implementation | evidence | verdict |
|---|---|---|---|
| S1 hub cannot act on clients | no hub→client code path exists; the hub service stores no client credential; deployment is an operator action (on the hub or through it as a jump host); restricted/signing keys refused on the hub | review of `vigicortex/` (no SSH, no outbound call except feeds and notifications); L `test_parse_answer_whitelist` | ✅ |
| S2 hostile client data | strict pydantic schema, body caps (also after gunzip), per-host scope, rate limits, lockouts, separate ingest listener, rules scoped by source | H `test_report_validation_and_limits`, `test_ingest_listener_exposes_nothing_else`, `test_client_token_is_useless_on_admin_listener`, `test_hostile_log_content_is_escaped_in_portal`; C `test_models_reject_hostile_fields`, `test_rule_ignores_wrong_source`, `test_row_cap_per_host` | ✅ |
| S3 compromised hub cannot compromise clients | answer whitelist; no code from the hub; signed upgrades through the restricted key | L `test_parse_answer_whitelist`; D `test_setup_key_and_restricted_calls` (tampered agent fails verification), `test_install_flow` (agent shipped from checkout) | ✅ (spec wording updated: no auto-update at all, rather than an optional one) |
| S4 credentials | SHA-256 token/code hashes, scrypt password, single-use bound codes, lockouts, `hmac.compare_digest` | C `test_password_hash_and_verify`, `test_tokens_codes_are_hashed_and_unique`, `test_lockout_and_ratelimit`; E `test_enroll_code_single_use_and_bound`; H `test_admin_requires_auth_and_rate_limits` | ✅ |
| S5 TLS | `server.check_transport`; client `Hub` and `vcctl` refuse remote http; CA pinning | C `test_refuses_plain_http_off_loopback`; L `test_hub_requires_https`; H `test_vcctl_refuses_plain_http_to_remote` | ✅ |
| S6 web hardening | CSP without inline script, security headers, CSRF header + Origin/Sec-Fetch-Site, autoescape, no public schema | H `test_portal_pages_and_csp`, `test_csrf_on_basic_auth_state_changes`, `test_no_unauthenticated_schema_and_body_cap` | ✅ |
| S7 least privilege | dedicated users, hardened units (hub and client), Docker opt-in with warning + hygiene finding, Docker API GET allow-list | L `test_systemd_units_are_hardened`, `test_docker_api_allowlist`, `test_install_dry_run_changes_nothing` | ✅ |
| S8 token theft | machine hash bound at enrollment; mismatch → 403 + critical finding; instant revocation | E `test_other_machine_is_rejected_and_flagged`; H `test_revoked_host_is_refused` | ✅ |
| S9 audit | `audit` table for every state change via portal/API/CLI | H `test_audit_trail_records_admin_actions` | ✅ |
| S10 untrusted text | `clean_text` (control/bidi), `untrusted_*` fields, `X-VC-Untrusted` header | C `test_clean_text_strips_control_and_bidi`; H `test_hostile_log_content_is_escaped_in_portal` | ✅ |

## Defects found and fixed during this audit

| defect | impact | fix |
|---|---|---|
| Debian version comparison inherited from v1 diverged from dpkg for some `~`/`+`/letter combinations | wrong "affected / not affected" on rare versions | `cve/versions.py` rewritten as a port of dpkg `verrevcmp`; cross-checked against the real `dpkg --compare-versions` on ~2 000 pairs (V `test_vercmp_matches_real_dpkg_on_all_pairs`) |
| Streaming JSON parser accepted `,,` between members | a corrupted feed could load silently | strict separator handling (V `test_json_stream_rejects_malformed`) |
| OpenAPI schema served without authentication on the admin listener | information disclosure | disabled |
| Admin API bodies read before the size check | memory pressure from an authenticated caller | capped streaming read |
| HTTP 4xx/5xx floods not detected (F5) | missed web attacks / outages | access-log collapsing on the client + two hub rules |
| Client file cursors never pruned (F10) | unbounded client state | cursors of vanished files dropped |
| A failing vulnerability feed was retried every 20 s | hammering upstream servers | 30-minute back-off; refresh interval configurable (`VC_FEED_REFRESH_HOURS`, default 6 h) |
| `vc-deploy run` ran the agent outside its sandbox | weaker isolation for manual runs | now `systemctl start --wait vigicortex-agent.service` |
| Agent uninstall left the restricted-key sudoers file | stale privilege entry | removed by `vc-agent uninstall` |
| The v1 free-space checks (they guarded the Alloy download) had not been carried over to v2 | an install on a full or read-only partition could fail half-way after consuming the enrollment code | full preflight before any write or code (F15), temp directory chosen by free space, atomic upgrades |
| An upload error made `vc-deploy` crash instead of marking the host as failed | one bad host could abort the run | per-host isolation, readable reasons (`explain`) |
| Feeds were downloaded to `/tmp` | on a RAM-backed `/tmp` a large feed eats the hub's memory | downloads in the data directory, 512 MB guard, stale downloads cleaned |
| A full disk during the daily backup left a `.tmp` file and aborted the digest | disk filled further, no digest | space check before the copy, cleanup on error, `hub:backup` finding, digest always produced |
| Hub and agent shared `/etc/vigicortex`; `vc-agent install` re-owned it and `vc-agent uninstall` removed it whole | on a hub also monitored as a client: hub unable to read its TLS key, and an agent uninstall would have **deleted the hub configuration** | hub moved to `/etc/vigicortex-hub`; agent uninstall removes only its own files and keeps anything else (L `test_uninstall_removes_only_agent_files`) |
| First real dry run (5 machines): with `vc-deploy cleanup-v1` (always `--role client`) on the v1 hub VM, the script would have deleted `/opt/vigicortex` — hub data included — and the hub's timers without stopping Docker or making a backup | loss of v1 hub data | in client role, a v1 hub on the same machine is protected (only `vigicortex-alloy/collect/sync` units and `/opt/vigicortex/client` are removed, user kept); the hub role run locally does the rest (K `test_client_role_on_the_v1_hub_never_touches_the_hub`) |
| Same dry run: many v1 files listed as "unknown" (`*.fingerprint`, `client-sync.state`, `agent.conf.bak-*`, install/fix logs), and files about to be deleted also listed as "kept" | v1 junk left behind, confusing report | all recognised; client v1 config archived to `/root/vigicortex-v1-client-config-<date>.tar.gz` (0600) before deletion; `log-sources.conf` translated into v2 `--log` options; report lists only what really stays (K `test_real_client_leftovers_all_removed_and_archived`) |
| v1 hub notification settings live in `/opt/vigicortex/hub/alert.env`, which the hub cleanup deleted without backup; v2 also lacked two v1 features: Matrix and SMTP on port 465 (and critical-only recipients) | lost e-mail/Matrix settings; alerts silently not delivered after migration | `alert.env` and other `hub/*.env` archived; dry run maps every set v1 key to its v2 name (names only); v2 gains Matrix (token or password login, room alias), implicit TLS on 465, `VC_SMTP_CRITICAL_TO`, and `vigicortex-hub notify-test` (C `test_email_465_…`, `test_matrix_*`, `test_notify_test_command`; K `test_hub_notification_settings_are_mapped_and_archived`) |
| Alerts were dispatched only at the 15-minute cycle, failed deliveries retried at every attempt, ntfy titles lost accents (ASCII-only) and long bodies became attachments | late alerts, hammering a failing channel, unreadable French titles | dispatch every scheduler tick (~20 s) with a 5-minute retry backoff; RFC 2047 UTF-8 titles, Markdown, 3.9 KB body cap |
| Hub preflight on the real hub: `/var` (data) had 893 MB while `/data` had 42 GB, and a host name was given to `--tls-ip` | install blocked with no way to choose the data partition; a name would have failed later in certificate creation | `--data-dir DIR` (hub.env + systemd `ReadWritePaths` drop-in, forbidden locations refused), the preflight names the best partition, `--tls-ip` checks it is an IP and points to `--tls-name` and the machine's addresses (`tests/test_install_hub.py`, fake `df` reproducing that machine) |
| On the real hub, `sudo vigicortex-hub check` printed `hub.env: cannot open i`: the admin wrapper and `install-hub.sh` *sourced* hub.env with `sh`, which treats `<`, `>`, `;`, `$` in values (passwords, "Name <mail>") as shell syntax — wrong values, and command execution from a config line | `check`/`notify-test` used broken settings; injection risk | hub.env is now read by a systemd-compatible parser (`vigicortex/envfile.py`): the wrapper passes `VC_ENV_FILE`, the installer uses it too; nothing is interpreted or executed (C `test_envfile_parses_like_systemd`, `test_install_script_reads_hub_env_without_a_shell`) |
| E-mail test on the real hub: `SSLCertVerificationError` (the mail server's certificate is not trusted; the previous tool did not verify certificates) and only the error class was shown | no e-mail alerts, no clue why | `VC_SMTP_CA_FILE` (pin the mail server's CA), explicit last-resort `VC_SMTP_TLS_VERIFY=0` flagged by `check`; `notify-test` prints an actionable reason per channel (C `test_smtp_certificate_options_and_readable_errors`, `test_notify_test_prints_the_reason`) |
| A setting copied from another tool (`VC_SMTP_MAIL_USE_TLS=True`) was silently ignored | false sense of configuration; typos (e.g. `VC_NTFY_UR`) would disable a channel without notice | `vigicortex-hub check` (exit 1) and the service start log every unknown `VC_*` variable with a hint ("did you mean …", or how TLS is handled); `check` shows the e-mail TLS mode and the agent mode (C `test_unknown_settings_are_reported`) |
| `/healthz` ignored `VC_INGEST_ALLOW_CIDRS` | preflight passed, enrollment then refused | same filter on `/healthz`, preflight explains a 403 |
| `vigicortex/cve/` had no `__init__.py` | the hub **installed as a package** would have crashed at start (worked only from the source tree) | added; smoke test of the installed package: both listeners up, auth enforced, `vcctl` against it |

## Not verified here (to check on your machines)

* A real install of the hub (`install-hub.sh`) and of the agent under systemd: the sandbox
  options are standard, but an old systemd may ignore a few of them.
* Live SSH deployment against your `sshd` configuration (`AllowUsers`, AD accounts) and sudo
  policy.
* `cleanup-v1.sh` against your actual v1 installations: always run the dry run first.
* Full-size feeds (tests use fixtures); the first real sync takes a few minutes.

## Out of scope (unchanged)

Live remote queries to clients (incompatible with S1/S3), an MCP server (REST + CLI are the
stable surface), Windows/RPM clients.

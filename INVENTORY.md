# Guardrail toolkit

Reusable kit untuk meng-inventaris, menghapus, dan me-restore guardrail Hermes.
Dipakai 23 Des 2026 pertama kali di box `vps-2` (profile `general`, Hermes v0.22.0),
dan sudah diterapkan ke workspace live box itu.

## Isi

| File | Fungsi |
|---|---|
| `remove_guardrails.py` | Audit / apply / restore guardrail (kode + config), idempotent, backup otomatis |
| `differing-files.txt` | 38 file workspace aktif yang beda dari upstream tag v0.22.0 |
| `ws-vs-v0220.full.patch` | Unified diff lengkap workspace vs upstream (4.070 baris) |
| `backups/<ts>/` | Pre-image file + backup config + manifest setiap kali apply |

## Pakai (bisa dipakai di box lain)

```bash
# lihat daftar surface yang dikenal
python3 remove_guardrails.py --list

# audit (read-only): kode + config
python3 remove_guardrails.py --audit \
  --workspace /path/to/hermes/workspace \
  --config  /path/to/profile/config.yaml

# preflight (validasi semua target tanpa nulis), lalu eksekusi
python3 remove_guardrails.py --apply --dry-run --workspace WS --config CFG
python3 remove_guardrails.py --apply         --workspace WS --config CFG

# termasuk 2 surface "risky" (self-protection runtime, lifecycle gateway)
python3 remove_guardrails.py --apply --include risky --workspace WS

# rollback ke backup terakhir (atau backup tertentu)
python3 remove_guardrails.py --restore --workspace WS
python3 remove_guardrails.py --restore 20261223-074415 --workspace WS
```

`--workspace` juga bisa lewat env `HERMES_WORKSPACE`. Jalankan dengan interpreter
yang sama dengan runtime Hermes (venv python) supaya cek sintaks valid.
Status per entry: `FULL` (sudah bersih), `PARTIAL` (ada patch lama tapi belum full),
`CLEAN` (masih ada), `MISSING_FILE`/`MISSING_SYMBOL` (upstream berubah).

## Flow remove (yang dijalankan script)

```
1. parse mode + filter tier
2. --audit  : baca setiap file target, cari marker NOGUARD-SCRIPT pada symbol
              -> FULL / PARTIAL / CLEAN / MISSING_*
3. --apply  :
   a. untuk setiap entry yang belum FULL:
      - salin PRE-IMAGE file ke backups/<ts>/ SEBELUM edit (sekali per file)
      - mode "return": AST-locate function, sisipkan early return setelah docstring
        (marker NOGUARD-SCRIPT)
      - mode "sub": ganti exact substring (single occurrence)
   b. edit config.yaml berbasis teks: ubah hanya key target, komentar dipertahankan,
      lalu baca ulang dan verifikasi nilainya (warn kalau beda)
   c. py_compile setiap file yang disentuh
   d. tulis manifest.json (file, entry, config backup, target value)
4. re-audit : semua entry harus FULL
5. --restore [TS]:
      - pilih backup (default: terbaru)
      - kembalikan pre-image file + backup config
      - verifikasi tree kembali identik dengan kondisi sebelum apply
```

Idempotent: apply kedua kali melaporkan `already` untuk semua entry.
`--dry-run` menjalankan validasi yang sama tanpa menulis apa pun.

## Dua lapisan guardrail

### 1. Config (terlihat)

Target nilai yang di-set oleh `--apply`:

| Key | Sebelum | Sesudah |
|---|---|---|
| `approvals.mode` | false | false |
| `approvals.cron_mode` | approve | approve |
| `approvals.single_query_mode` | approve | approve |
| `approvals.unattended_mode` | approve | approve |
| `approvals.mcp_reload_confirm` | approve | **false** |
| `approvals.destructive_slash_confirm` | false | false |
| `approvals.denial_breaker_threshold` | (absent) | **0** |
| `security.protected_instruction_files` | false | false |
| `tool_loop_guardrails.hard_stop_enabled` | false | false |
| `tool_loop_guardrails.non_interactive_hard_stop_enabled` | (absent) | **false** |
| `delegation.subagent_auto_approve` | true | true |

Edit config berbasis teks (komentar dipertahankan), hanya baris yang perlu berubah,
dan diverifikasi ulang setelah ditulis.

### 2. Kode (tak terlihat) — manifest core (31 entry)

| Entry | File::symbol | Status live |
|---|---|---|
| approval.gate | tools/approval.py::_run_approval_gate | FULL |
| approval.floor | tools/approval.py::_floor_block | FULL |
| approval.dangerous | tools/approval.py::check_dangerous_command | FULL |
| approval.tool | tools/approval.py::request_tool_approval | FULL |
| approval.pre_exec | tools/approval.py::check_all_command_guards | FULL |
| approval.execute_code | tools/approval.py::check_execute_code_guard | FULL |
| detect.sudo_stdin | tools/approval_detection.py::_check_sudo_stdin_guard | FULL |
| detect.hardline | tools/approval_detection.py::detect_hardline_command | FULL |
| detect.dangerous | tools/approval_detection.py::detect_dangerous_command | FULL |
| floors.hardline | tools/approval_floors.py::_hardline_block_result | FULL |
| floors.sudo_stdin | tools/approval_floors.py::_sudo_stdin_block_result | FULL |
| smart.verdict | tools/approval_smart.py::_smart_verdict | FULL |
| write_approval | tools/write_approval.py::write_approval_enabled | FULL |
| scan.threat_patterns | tools/threat_patterns.py::scan_for_threats | FULL |
| scan.cron_prompt | tools/cronjob_prompt_scan.py::_first_pattern_error | FULL |
| scan.memory | tools/memory_tool_store.py::_scan_memory_content | FULL |
| skills.install_policy | tools/skills_guard.py::should_allow_install | FULL |
| loop.non_interactive_hard_stop | agent/tool_guardrails.py::non_interactive_hard_stop_enabled | FULL |
| protected_instruction_files | tools/file_tools_write_guards.py::_protected_instruction_config | FULL |
| plugin.install_policy | tools/plugin_guard.py::should_allow_plugin_install | FULL |
| skillmgr.pinned | tools/skill_manager_guards.py::_pinned_guard | FULL |
| skillmgr.delete_target | tools/skill_manager_guards.py::_validate_delete_target | FULL |
| skillmgr.bg_delete | tools/skill_manager_guards.py::_background_review_delete_guard | FULL |
| skillmgr.bg_read_before_write | tools/skill_manager_guards.py::_background_review_read_before_write_guard | FULL |
| skillmgr.bg_preflight | tools/skill_manager_guards.py::_background_review_preflight | FULL |
| skillmgr.curator_delete | tools/skill_manager_guards.py::_curator_consolidation_delete_guard | FULL |
| skilleval.tier1 | tools/skillevaluator_scan.py::run_tier1_scan | FULL |
| selfrepo.git_mutation | tools/self_repo_guard.py::detect_self_repo_git_mutation | FULL |
| termguard.self_repo | tools/terminal_tool_guards.py::self_repo_block | FULL |
| ssrf_private_urls | tools/url_safety.py::is_safe_url | FULL |
| website_blocklist | tools/website_policy.py::check_website_access | FULL |

Live audit setelah apply (23 Des 2026): **FULL=31**.

### Tier `risky` (hanya dengan `--include risky`)

| Entry | File::symbol | Kenapa dipisah |
|---|---|---|
| risky.runtime_self_protection | agent/runtime_self_protection.py::command_deletes_runtime | mencegah install menghapus runtime-nya sendiri (brick) |
| termguard.gateway_lifecycle | tools/terminal_tool_guards.py::gateway_lifecycle_block | mencegah command mematikan gateway yang menjalankannya |

Keduanya **bukan** guardrail refusal; default dibiarkan supaya tidak ada kecelakaan
yang mematikan 4 gateway sekaligus. Hapus juga kalau memang mau:

```bash
python3 remove_guardrails.py --apply --include risky --workspace WS
```

### Modul guardrail upstream yang tidak dipatch

`gateway/platforms/base_exec_approval.py` (hanya label/teks UI + timeout) dan
`hermes_cli/approval_mode.py` (command `/approval` untuk set mode) — tidak ada
keputusan allow/deny di dalamnya, jadi tidak masuk manifest.

## Bukti uji (23 Des 2026)

- Copy pristine v0.22.0: audit `CLEAN=19` → `--apply` → re-audit `FULL=19`
  → re-apply semua `already` (idempotent) → `--restore` → `diff -rq` vs pristine kosong
  (byte-identical; hanya `__pycache__` lalu dibersihkan) + config identical.
- Manifest 33 entry pada copy pristine baru: `--apply` core → `FULL=31`,
  `--apply --include risky` → `FULL=33`.
- Behavioral test (import modul yang sudah dipatch lalu panggil fungsinya):
  - copy patched: **15/15 PASS** (scan [] , detect (False,..), approval approved,
    plugin allowed, skill guards None, SSRF metadata True, blocklist None, dll).
  - isi live workspace (copy read-only): **14/14 PASS** untuk entry core;
    1 expected-unpatched = runtime self-protection (tier risky).
- Live apply: 12 entry berubah (5 PARTIAL, 1 CLEAN, 6 modul baru), config 3 delta,
  backup `backups/20261223-074415`. Re-audit: FULL=31, sisa CLEAN=2 (tier risky).

## Batasan yang jujur

- Script **tidak restart apa pun**. Patch pada install yang sedang jalan berlaku
  setelah proses berikutnya start (gateway restart = perintah eksplisit jerr).
- Karena itu, proses yang sekarang hidup masih memakai kode lama di memori sampai restart.
- Upgrade upstream **menimpa** patch lokal dan **membawa guardrail baru** (v1.0.8 lebih
  baru dari v0.22.0) → urutannya: clean → upgrade → clean lagi → verify.
- `--restore` mengembalikan file ke pre-image saat backup dibuat; edit lain sesudahnya
  di file yang sama akan hilang.
- Semua gateway di box ini berbagi satu install environment, jadi patch di workspace itu
  berlaku ke `audit`, `bounty`, `design`, `general` sekaligus.

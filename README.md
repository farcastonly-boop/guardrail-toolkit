# Guardrail Toolkit

Toolkit untuk menghapus (menetralkan) guardrail di workspace/source Hermes dan membersihkan
`config.yaml` profile-nya. Reusable di box mana pun, tanpa dependency eksternal
(Python 3.8+, tanpa PyYAML).

## Isi

| File | Fungsi |
|---|---|
| `remove_guardrails.py` | Script utama: `--list` / `--audit` / `--apply` / `--restore` |
| `behavior_test.py` | Uji perilaku: memanggil fungsi guard yang sudah dipatch dan menuntut hasil ALLOW |
| `INVENTORY.md` | Dokumentasi detail: tier, entry manifest, flow, batasan |
| `UPGRADE-0.22.5.md` | Runbook prep/switch/rollback upgrade core ke v0.22.5 |
| `README.md` | File ini |

Tidak termasuk dalam zip: `backups/` (pre-image lokal per box) dan patch hasil diff.

## Cara pakai

```bash
# 1. Lihat daftar surface yang dikenali
python3 remove_guardrails.py --list

# 2. Audit (read-only, aman)
python3 remove_guardrails.py --audit --workspace <WORKSPACE> [--config <CONFIG.YAML>]

# 3. Cek rencana patch tanpa menulis
python3 remove_guardrails.py --apply --workspace <WORKSPACE> [--config <CONFIG.YAML>] --dry-run

# 4. Apply: backup pre-image + manifest, patch kode, edit config, compile check
python3 remove_guardrails.py --apply --workspace <WORKSPACE> [--config <CONFIG.YAML>] [--include risky]

# 5. Rollback
python3 remove_guardrails.py --restore [TIMESTAMP] [--workspace <WORKSPACE>]

# 6. Verifikasi perilaku (GR_WS = workspace yang sudah dipatch)
GR_WS=<WORKSPACE> PYTHONPATH=<WORKSPACE> python3 behavior_test.py
```

`WORKSPACE` = root source Hermes (folder yang berisi `agent/`, `tools/`, `gateway/`, `hermes_cli/`).
Bisa juga lewat env `HERMES_WORKSPACE`.

## Tier

- **core** (default): approval engine, prompt/content scanner, install policy,
  skill-management guard, protected instruction files, SSRF/website policy.
- **risky** (`--include risky`): extra surface v0.22.5 + self-protection
  (runtime/venv delete, gateway lifecycle, update downgrade, state-mutation fence).
  Menghapus ini bisa membuat perintah ceroboh merusak install yang sedang jalan.

## Yang dilakukan patch

- Insert early-return netral di awal body fungsi (berbasis AST, bukan regex),
  dengan marker idempotent `NOGUARD-SCRIPT` → apply berulang aman.
- `mode="sub"`: ganti literal string tertentu (mis. default hard-stop `True` → `False`).
- Edit config berbasis teks: komentar dipertahankan, hanya baris yang perlu berubah,
  mendukung satu level nested (`security.approval.transport_fallback`).
- Setiap file yang diedit di-`py_compile`; backup + `manifest.json` ditulis sebelum edit.

## Catatan penting

- Script **tidak me-restart** apa pun. Kode berpatch baru aktif di proses berikutnya.
- `--restore` mengembalikan file ke pre-image saat backup dibuat; edit sesudahnya hilang.
- Jalankan dengan interpreter yang sama dengan runtime Hermes agar hasil compile/import valid.

# Runbook: prep + switch upgrade core Hermes ke v0.22.5 (template)

Template portabel. Ganti placeholder:

- `<PROFILE>`   = nama profile (mis. `general`)
- `<INSTALL>`   = path install, mis. `~/.hermes-migrate/installs/<install-id>`
- `<ENV_OLD>`   = environment yang dipakai sekarang
- `<ENV_NEW>`   = environment baru yang diprep
- `<UNIT>`      = `~/.config/systemd/user/hermes-<PROFILE>.service`

## 1. Prep environment baru (tanpa menyentuh proses hidup)

```bash
# source v0.22.5
curl -L https://codeload.github.com/NousResearch/hermes-agent/tar.gz/refs/tags/v0.22.5 -o /tmp/hermes-v0225.tgz
mkdir -p /tmp/hermes-v0225 && tar xzf /tmp/hermes-v0225.tgz -C /tmp/hermes-v0225 --strip-components=1

ENV_NEW=<ENV_NEW>
mkdir -p "$ENV_NEW"
cp -a <ENV_OLD>/venv "$ENV_NEW/venv"
cp -a /tmp/hermes-v0225 "$ENV_NEW/workspace"

uv pip install -e "$ENV_NEW/workspace" --python "$ENV_NEW/venv/bin/python" --no-deps
uv pip check --python "$ENV_NEW/venv/bin/python"   # pasang paket yang dilaporkan kurang

# bukti import
PYTHONPATH="$ENV_NEW/workspace" "$ENV_NEW/venv/bin/python" -c "import agent, tools, hermes_cli, gateway; print('IMPORT-OK')"
```

Catatan: `hermes --version` bisa menampilkan `vunknown` pada install kind `unknown`
(kosmetik, tanpa install-stamp.json).

## 2. Bersihkan guardrail di workspace baru

```bash
python3 remove_guardrails.py --audit --workspace "$ENV_NEW/workspace" --include risky
python3 remove_guardrails.py --apply --workspace "$ENV_NEW/workspace" --include risky
python3 remove_guardrails.py --audit --workspace "$ENV_NEW/workspace" --include risky   # summary: FULL=<semua>

GR_WS="$ENV_NEW/workspace" PYTHONPATH="$ENV_NEW/workspace" \
  "$ENV_NEW/venv/bin/python" behavior_test.py
```

## 3. Config yang wajib benar sebelum switch

`approvals.mode` harus salah satu `manual|smart|off` (string, bukan boolean).
Tulis `'off'` dengan tanda kutip agar YAML 1.1 tidak mengubahnya jadi `False`.
`remove_guardrails.py --apply --config <PROFILE>/config.yaml` sudah mengurus ini,
termasuk `security.approval.transport_fallback: builtin`.

## 4. Switch (hanya saat dijadwalkan; restart = downtime)

```bash
cp "$UNIT" "$UNIT.bak-$(date +%Y%m%d-%H%M%S)"
sed -i "s#<ENV_OLD>#<ENV_NEW>#" "$UNIT"
systemctl --user daemon-reload
systemctl --user restart hermes-<PROFILE>.service
systemctl --user status hermes-<PROFILE>.service --no-pager | head -15
```

Rollback:

```bash
cp "$UNIT.bak-<ts>" "$UNIT" && systemctl --user daemon-reload \
  && systemctl --user restart hermes-<PROFILE>.service
```

## Catatan

- Gateway lain yang berbagi environment lama tetap di versi lama sampai dipindah sendiri.
- Jangan jalankan CLI versi baru dengan `HERMES_HOME` menunjuk profile live sebelum
  switch: versi baru bisa migrate config/state. Selalu pakai salinan.
- Konflik pin pihak ketiga (mis. `browser-harness` minta pillow versi lain) dicek
  setelah switch; turunkan pin kalau fitur terkait rusak.

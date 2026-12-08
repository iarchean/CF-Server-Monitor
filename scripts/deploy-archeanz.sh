#!/usr/bin/env bash
# 构建并部署 status.archeanz.com（wrangler.archeanz.toml）。
set -euo pipefail
cd "$(dirname "$0")/.."
source "${INFRA_ENVRC:-$HOME/Developer/iarchean/infra-personal/.envrc}" >/dev/null
export CLOUDFLARE_ACCOUNT_ID="$TF_VAR_cloudflare_account_id"
npm ci --no-audit --no-fund
npm run build:frontend
npx wrangler deploy -c wrangler.archeanz.toml

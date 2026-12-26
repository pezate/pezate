# SPDX-License-Identifier: Apache-2.0
# Copyright The pezate Authors
# Synthetic input: write configuration files from here-documents, through
# tee and through cat redirected to a file. The bodies become data
# sections d1 and d2; the canonical script reads them from PEZATE_DATA.
set -euo pipefail
conf=/etc/nginx/conf.d/app.conf
mkdir -p -- /etc/nginx/conf.d
tee -- "$conf" > /dev/null <<'EOF'
server {
	listen 8080;
	server_name app.example.test;
	location / {
		proxy_pass http://127.0.0.1:9000;
	}
}
EOF
cat <<'EOF' >> /etc/app/env
LOG_LEVEL=info
EOF
if [[ -f "$conf" ]]; then
  systemctl reload nginx.service
fi

#!/usr/bin/env bash
# EAAI project, step 1: base packages, Docker, Python environment.
# Run inside an interactive SSH session (sudo will ask for your password):
#   bash ~/01_base.sh 2>&1 | tee ~/01_base.log
set -euo pipefail

DATA=/data/eaai

sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  docker.io docker-compose-v2 git curl jq tmux htop tcpdump \
  python3 python3-venv python3-pip

sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"

sudo mkdir -p "$DATA"/{runs,logs,data}
sudo chown -R "$USER":"$USER" "$DATA"

python3 -m venv "$HOME/eaai-venv"
"$HOME/eaai-venv/bin/pip" install --upgrade pip
"$HOME/eaai-venv/bin/pip" install numpy pandas scipy scikit-learn lightgbm matplotlib pymodbus
"$HOME/eaai-venv/bin/pip" freeze > "$DATA/logs/pip-freeze.txt"

echo "== versions =="
docker --version
docker compose version
"$HOME/eaai-venv/bin/python" --version
"$HOME/eaai-venv/bin/python" -c "import pymodbus, sklearn, lightgbm; print('pymodbus', pymodbus.__version__, '| sklearn', sklearn.__version__, '| lightgbm', lightgbm.__version__)"
echo
echo "DONE. Log out and log back in once, so the docker group takes effect."

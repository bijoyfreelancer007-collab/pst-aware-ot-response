#!/usr/bin/env bash
# EAAI project, step 0: server check. Read-only, changes nothing.
echo "== OS =="; . /etc/os-release && echo "$PRETTY_NAME"; uname -r
echo "== CPU =="; echo "cores: $(nproc)"; lscpu | grep -E 'Model name' || true
echo "== RAM =="; free -h | sed -n '1,2p'
echo "== Disk =="; df -h --output=source,size,avail,target -x tmpfs -x devtmpfs -x overlay 2>/dev/null
echo "== GPU =="; (command -v nvidia-smi >/dev/null && nvidia-smi -L) || echo "no NVIDIA GPU"
echo "== Docker =="
if command -v docker >/dev/null; then
  docker --version
  docker compose version 2>/dev/null || echo "docker compose plugin: missing"
  if id -nG | grep -qw docker; then echo "user in docker group: yes"; else echo "user in docker group: no"; fi
  echo "running containers: $(docker ps -q 2>/dev/null | wc -l)"
else
  echo "docker: not installed"
fi
echo "== Python =="; python3 --version 2>/dev/null || echo "python3: missing"
echo "== Load =="; uptime
echo "== Network =="; ip -br addr | grep -v '^lo'

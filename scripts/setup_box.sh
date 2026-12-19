#!/usr/bin/env bash
# GhostRecon box setup for small VPS (1 vCPU / 1 GB).
# Adds swap (prevents OOM thrash during Go builds) and installs the active-recon
# tool suite ONE AT A TIME with capped build parallelism. Safe to re-run.
set -u

echo "[setup] === swap ==="
if sudo swapon --show | grep -q .; then
  echo "[setup] swap already present:"; sudo swapon --show
else
  echo "[setup] creating 2G swapfile..."
  sudo fallocate -l 2G /swapfile 2>/dev/null || sudo dd if=/dev/zero of=/swapfile bs=1M count=2048
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  echo "[setup] swap on (persists across reboot)."
fi

echo "[setup] === Go ==="
export PATH="$HOME/go/bin:/snap/bin:/usr/local/go/bin:$PATH"
if ! command -v go >/dev/null; then
  echo "[setup] installing Go via snap..."
  sudo snap install go --classic
fi
go version || { echo "[setup] Go install failed"; exit 1; }

echo "[setup] === recon tools (serial, low-memory builds) ==="
export GOFLAGS="-p=1" GOMAXPROCS=1 GOTOOLCHAIN=auto GO111MODULE=on GOBIN="$HOME/go/bin"
sudo apt-get install -y nmap >/dev/null 2>&1 && echo "[setup] nmap ok"

declare -A T=(
  [subfinder]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  [httpx]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
  [katana]="github.com/projectdiscovery/katana/cmd/katana@latest"
  [gau]="github.com/lc/gau/v2/cmd/gau@latest"
  [ffuf]="github.com/ffuf/ffuf/v2@latest"
  [nuclei]="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
)
for name in subfinder httpx katana gau ffuf nuclei; do
  if command -v "$name" >/dev/null || [ -x "$HOME/go/bin/$name" ]; then
    echo "[setup] $name already installed"; continue
  fi
  echo "[setup] go install $name ..."
  if go install "${T[$name]}"; then echo "[setup] $name OK"; else echo "[setup] $name FAILED"; fi
done

# nuclei templates (best-effort)
if [ -x "$HOME/go/bin/nuclei" ]; then "$HOME/go/bin/nuclei" -update-templates -silent 2>/dev/null && echo "[setup] nuclei templates ok"; fi

# Ensure ~/go/bin on PATH for future shells
grep -q 'go/bin' "$HOME/.bashrc" || echo 'export PATH="$HOME/go/bin:/snap/bin:$PATH"' >> "$HOME/.bashrc"

echo "[setup] === done. installed in ~/go/bin: ==="
ls "$HOME/go/bin" 2>/dev/null

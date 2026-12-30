package main

import (
	"fmt"
	"net/http"
	"strings"
)

const defaultReleaseRepo = "chahakshahcs5/tunnel-gate"

func (s *Server) panelBaseURL() string {
	if s.reservedHost != "" {
		return "https://" + s.reservedHost
	}
	return "http://" + s.addr
}

func (s *Server) releaseRepoSlug() string {
	if strings.TrimSpace(s.releaseRepo) != "" {
		return strings.TrimSpace(s.releaseRepo)
	}
	return defaultReleaseRepo
}

// handleInstallSh serves a POSIX install script that downloads the matching
// tunnel-client binary from GitHub Releases and saves this gateway URL as the
// local default so users can simply run `tunnel-client --3000`.
func (s *Server) handleInstallSh(w http.ResponseWriter, _ *http.Request) {
	base := s.panelBaseURL()
	repo := s.releaseRepoSlug()
	script := fmt.Sprintf(`#!/bin/sh
set -eu

SERVER_URL="%s"
REPO="%s"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  linux) OS="linux" ;;
  darwin) OS="darwin" ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

ASSET="tunnel-client-${OS}-${ARCH}"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"

INSTALL_DIR="${HOME}/.local/bin"
if [ -w /usr/local/bin ]; then
  INSTALL_DIR="/usr/local/bin"
fi
mkdir -p "$INSTALL_DIR"

echo "Downloading ${ASSET} from ${REPO}..."
curl -fsSL "$URL" -o "${INSTALL_DIR}/tunnel-client"
chmod +x "${INSTALL_DIR}/tunnel-client"

if [ "$OS" = "darwin" ]; then
  CFG_DIR="${HOME}/Library/Application Support/tunnel-gate"
else
  CFG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/tunnel-gate"
fi
mkdir -p "$CFG_DIR"
printf '%%s\n' "$SERVER_URL" > "${CFG_DIR}/server"

echo ""
echo "Installed tunnel-client to ${INSTALL_DIR}/tunnel-client"
echo "Default gateway saved: ${SERVER_URL}"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
echo ""
echo "Quick start:"
echo "  tunnel-client --3000"
`, base, repo)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

// handleInstallPS1 serves a Windows PowerShell install script that downloads
// tunnel-client-windows-amd64.exe from GitHub Releases and saves this gateway
// URL as the local default so users can simply run `tunnel-client --3000`.
func (s *Server) handleInstallPS1(w http.ResponseWriter, _ *http.Request) {
	base := s.panelBaseURL()
	repo := s.releaseRepoSlug()
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$ServerUrl = '%s'
$Repo = '%s'
$Url = "https://github.com/$Repo/releases/latest/download/tunnel-client-windows-amd64.exe"

$InstallDir = Join-Path $env:LOCALAPPDATA 'TunnelGate'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$ExePath = Join-Path $InstallDir 'tunnel-client.exe'

Write-Host "Downloading tunnel-client-windows-amd64.exe from $Repo..."
Invoke-WebRequest -Uri $Url -OutFile $ExePath

$CfgDir = Join-Path $env:APPDATA 'tunnel-gate'
New-Item -ItemType Directory -Force -Path $CfgDir | Out-Null
Set-Content -Path (Join-Path $CfgDir 'server') -Value $ServerUrl -Encoding ascii

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not $UserPath) { $UserPath = '' }
if ($UserPath.Split(';') -notcontains $InstallDir) {
  $NextPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
  [Environment]::SetEnvironmentVariable('Path', $NextPath, 'User')
  $env:Path = "$env:Path;$InstallDir"
}

Write-Host ""
Write-Host "Installed tunnel-client to $ExePath"
Write-Host "Default gateway saved: $ServerUrl"
Write-Host ""
Write-Host "Quick start (open a new terminal if needed):"
Write-Host "  tunnel-client --3000"
`, base, repo)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

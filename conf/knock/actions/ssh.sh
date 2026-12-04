#!/usr/bin/env bash
# wukong knock action: start sshd if it is not already running.
# The firewall allow entry is managed by wukong-knockd; this script only
# brings the service up. Keep it root-owned 0750.
set -euo pipefail

if systemctl is-active --quiet sshd 2>/dev/null; then
    exit 0
fi
if systemctl is-active --quiet ssh 2>/dev/null; then
    exit 0
fi

systemctl start sshd 2>/dev/null || systemctl start ssh 2>/dev/null || true

#!/bin/bash
# Temporary CVE-2026-145930 mitigation for reviewed Ubuntu 24.04 hosts.
# Run on the host with sudo bash ./disable-ktls.sh
# After booting a vendor-fixed kernel, sudo bash ./disable-ktls.sh --undo
# Check application requirements and have console access before remote use.
# Does not remove packages, restart services, force an unload or reboot.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022
stop() { echo "STOP: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || stop "Run as root on the host."
[[ $# == 0 || ( $# == 1 && $1 == --undo ) ]] || stop "Only --undo is supported."
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || stop "Reviewed for Ubuntu 24.04 only."
if systemd-detect-virt --container --quiet; then stop "Run on the host."; fi
for cmd in flock linux-version lsinitramfs update-initramfs ionice modprobe rmmod lsns; do
    command -v "$cmd" >/dev/null || stop "Missing $cmd."
done
exec 9</etc/modprobe.d
flock -n 9 || stop "Another run holds the lock."
conf=/etc/modprobe.d/00-dirtywrap-ktls.conf
rule='install tls /bin/false'
owned() { [[ -f $conf && ! -L $conf ]] && cmp -s "$conf" <(printf '%s\n' "$rule"); }
[[ ! -L $conf ]] || stop "Refusing a symlink at $conf."
if [[ -e $conf ]]; then owned || stop "Existing file differs at $conf."; fi
[[ -w /boot && -w /etc/modprobe.d ]] || stop "Read-only configuration or boot directory."
[[ $(df -Pm /boot | awk 'NR==2 {print $4}') -gt 512 ]] || stop "Check free space on /boot."
[[ $(df -Pm /var/tmp | awk 'NR==2 {print $4}') -gt 1024 ]] || stop "Check temporary space."
if pgrep -x 'dpkg|apt|apt-get|mkinitramfs' >/dev/null; then stop "Package or boot image update in progress."; fi
if [[ -d /etc/initramfs/post-update.d ]] && [[ -n $(run-parts --test /etc/initramfs/post-update.d) ]]; then
    stop "Review local boot image hooks first."
fi
versions=$(linux-version list)
grep -Fxq "$(uname -r)" <<<"$versions" || stop "Running kernel is missing from /boot."
for k in $versions; do
    [[ -f /boot/initrd.img-$k && ! -L /boot/initrd.img-$k && -f /lib/modules/$k/modules.dep ]] ||
        stop "Incomplete kernel files for $k."
    [[ ! -e /boot/initrd.img-$k.new && ! -e /boot/initrd.img-$k.dpkg-bak ]] ||
        stop "Check unfinished boot image update for $k."
done
if [[ ${1:-} == --undo ]]; then
    owned || stop "No matching rule to remove."
    rm -- "$conf"
else
    [[ $(cat /proc/sys/kernel/modules_disabled) == 0 ]] || stop "Module state is locked."
    [[ ! -d /sys/module/bonding ]] || stop "Bonding is loaded. Review networking first."
    if grep -isEq '^[[:space:]]*(bonds:|bond[-_]|bonding([[:space:]]|$)|tls([[:space:]]|$))' \
        /etc/netplan/*.yaml /etc/modules /etc/modules-load.d/*.conf /etc/initramfs-tools/modules /etc/network/interfaces; then
        stop "Explicit network or module setting needs review."
    fi
    for k in $versions; do
        grep -qx CONFIG_TLS=m "/boot/config-$k" || stop "kTLS is not modular on $k."
        for dev in /sys/class/net/*/device/driver; do
            [[ -L $dev ]] || stop "Cannot verify network hardware."
            driver=$(basename "$(readlink -f "$dev")")
            deps=$(modprobe -S "$k" --show-depends "$driver") || stop "Cannot verify $driver on $k."
            [[ -n $deps && $deps != *'/tls.ko'* && $deps != *'install '* ]] ||
                stop "Review $driver dependencies on $k."
        done
    done
    if [[ -d /sys/module/tls ]]; then
        [[ -z $(ls -A /sys/module/tls/holders) ]] || stop "A module depends on tls."
        namespaces=$(lsns -rn -t net -o PID)
        [[ -n $namespaces ]] || stop "Cannot inspect network namespaces."
        for pid in $namespaces; do
            awk '$1 ~ /^TlsCurr/ {n++} $2 != 0 {used=1} END {exit (n<4 || used)}' \
                "/proc/$pid/net/tls_stat" || stop "kTLS activity or incomplete namespace data for PID $pid."
        done
        [[ $(cat /sys/module/tls/refcnt) == 0 ]] || stop "tls is busy. No unload attempted."
    fi
    new=0
    cleanup() { if (( new )) && owned; then rm -- "$conf"; fi; }
    trap cleanup EXIT
    if ! owned; then
        (set -C; printf '%s\n' "$rule" > "$conf")
        new=1
    fi
    for name in tls tcp-ulp-tls; do
        plan=$(modprobe --show-depends "$name")
        [[ $plan =~ ^install[[:space:]]+/bin/false[[:space:]]*$ ]] || stop "Rule ineffective for $name."
    done
    if [[ -d /sys/module/tls ]]; then rmmod tls || stop "Kernel refused removal. No force used."; fi
    trap - EXIT
    echo "Live rule installed. Refreshing boot images."
fi
export TMPDIR=/var/tmp
ionice -c 3 nice -n 19 update-initramfs -u -k all || stop "Live configuration changed. Boot update incomplete. Check before reboot."
for k in $versions; do
    files=$(ionice -c 3 nice -n 19 lsinitramfs "/boot/initrd.img-$k") || stop "Unreadable boot image for $k."
    grep -qx 'init' <<<"$files" || stop "Missing init in $k."
    if grep -Fxq "${conf#/}" <<<"$files"; then present=yes; else present=no; fi
    if [[ ${1:-} == --undo ]]; then
        [[ $present == no ]] || stop "Rule remains in $k."
    else
        [[ $present == yes ]] || stop "Rule missing in $k."
    fi
    echo "Verified boot image $k"
done
if [[ ${1:-} == --undo ]]; then
    echo "Removed this rule without loading any module."
else
    owned || stop "Configuration changed during update."
    [[ ! -d /sys/module/tls ]] || stop "tls is loaded."
    ulp=$(cat /proc/sys/net/ipv4/tcp_available_ulp)
    [[ " $ulp " != *" tls "* ]] || stop "TLS remains registered."
    for name in tls tcp-ulp-tls; do
        plan=$(modprobe -n -v "$name")
        [[ $plan =~ ^install[[:space:]]+/bin/false[[:space:]]*$ ]] || stop "Check $name load policy."
    done
    echo "Verified kTLS is unloaded and normal module loading is blocked. Confirm again after the next boot."
fi

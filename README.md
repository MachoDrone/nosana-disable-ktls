# Disable kTLS on Ubuntu 24.04

A temporary mitigation for [Dirty Wrap (CVE-2026-145930)](https://ubuntu.com/security/CVE-2026-145930) on individually reviewed Linux hosts. The script blocks normal loading of the kernel `tls` module and unloads an idle copy. It leaves packaged kernel files in place. **Install and boot a vendor-fixed kernel as soon as one is available.**

## Before you run it

Use only on an Ubuntu 24.04 host with modular kTLS and standard initramfs-tools. Run on the host itself. Keep a working out-of-band console available. Review network bonding, NIC and storage driver dependencies, boot-time networking and any application that requires kernel TLS. Skip this workaround if unsure. The checks cannot predict future application or hardware requirements.

The script checks installed kernels, visible network drivers, references and available [kernel TLS statistics](https://docs.kernel.org/networking/tls.html#statistics). It stops on detected conflicts, including loaded bonding or a busy module. Do not force an unload or remove drivers to get past a check.

## Run

Download and review [disable-ktls.sh](disable-ktls.sh). From the directory containing the file, verify the tested SHA-256 before running it as root.

```bash
echo '527abd015cf21976c7af5398965fce059c6071713bf3244d373eb91426ccccde  disable-ktls.sh' | sha256sum -c - && sudo bash ./disable-ktls.sh
```

The script writes `/etc/modprobe.d/00-dirtywrap-ktls.conf`, checks the direct and alias load policies, and uses unforced `rmmod tls` if loaded. It rebuilds **all installed initramfs images** and checks for the rule in each. It requests no reboot or service restart. Leave the terminal connected until verification finishes.

If an image update fails, the live change may already be in effect and some images may have changed. Inspect the error and repair the images before rebooting. Do not assume a failed run rolled everything back.

## Verify and reverse

Check network connectivity and live workloads. Repeat these checks after the next normal reboot. The first test should succeed and both dry runs should print `install /bin/false`.

```bash
test ! -d /sys/module/tls && modprobe -n -v tls && modprobe -n -v tcp-ulp-tls
```

After confirming the running kernel contains the fix, remove this rule and regenerate the boot images with the same reviewed script.

```bash
sudo bash ./disable-ktls.sh --undo
```

The undo option leaves module loading to the system. It does not explicitly load kTLS.

## Test coverage

Tested live on six Ubuntu 24.04.4 hosts using generic 7.0 kernels. No job interruption or loss of connectivity was observed during the change. Post-reboot behavior, rollback and other Ubuntu versions have not been tested. This is a modprobe policy, so it cannot prevent a privileged administrator from loading a module directly.

# patch_status fixtures

Real captures from throwaway containers (no host data), unless marked synthetic:

| File | Source |
| --- | --- |
| `apt_debian12_upgrade.txt` | `apt-get -s upgrade` on debian:12 |
| `apt_ubuntu2404_upgrade.txt` | `apt-get -s upgrade` on ubuntu:24.04 |
| `apt_ubuntu2404_held_upgrade.txt` | same, with `apt-mark hold dpkg` |
| `apt_mixed_upgrade.txt` | synthetic: kernel, kept-back, multi-pocket and non-security lines |
| `needrestart_batch_*.txt` | synthetic, in the `needrestart -b` format |
| `dnf5_check_upgrade.txt`, `dnf5_advisory_updates.json` | fedora:43 (dnf5); the leading `Upgrades` header is part of the capture |
| `dnf4_check_upgrade.txt`, `dnf4_updateinfo_updates.txt` | rockylinux:9 (dnf 4) |
| `dnf4_check_upgrade_wrapped.txt`, `dnf_conf_excludes.txt` | synthetic |
| `zypper_list_updates.xml`, `zypper_list_patches.xml`, `zypper_locks.txt` | opensuse/leap:16.0 |
| `zypper_list_patches_security.xml`, `zypper_locks_none.txt` | synthetic |

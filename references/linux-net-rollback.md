# Linux network rollback: lab proof

What was tested for the recipe in "Linux host networking" in `../SKILL.md`.

This recipe was verified
2026-10-24 in lab VMs on ifupdown2 (Debian 13, the Proxmox stack), netplan (Debian 12, Ubuntu 24.04)
and NetworkManager (Rocky 9): a harmless change survived a cancelled timer, and a lockout (mgmt
address moved) was rescued by the timer alone in 124-174 s with a 120 s timer.

In that test a missing backup happened: the timer restores nothing and the lockout is permanent.

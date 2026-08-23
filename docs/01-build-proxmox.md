# 01 — Build the VMs (Proxmox VE 8, 16 GB host)

## Proxmox setup
1. Install Proxmox VE 8 on the host (boot USB, follow installer).
2. Web UI at `https://<host-ip>:8006`.
3. Create the isolated lab bridge **vmbr1** with no uplink:
   *Datacenter → node → System → Network → Create → Linux Bridge*,
   name `vmbr1`, leave "Bridge ports" empty, no IP. Apply.
   `vmbr0` (the default, NAT/uplink) stays for internet.

## ISOs to upload (all free)
- Windows Server 2022 eval — microsoft.com/evalcenter
- Windows 11 Enterprise eval — microsoft.com/evalcenter
- Ubuntu Server 22.04 LTS — ubuntu.com
- Kali Linux (installer) — kali.org

Upload via *local → ISO Images → Upload*.

## Create each VM
General pattern: *Create VM*, SCSI controller `VirtIO SCSI single`, disk on
local-lvm, network on **vmbr1** (except give SENSOR01 a second NIC on vmbr0
so it can NAT the lab to the internet — see docs/04).

| VM | ISO | Cores | RAM | Disk |
|---|---|---|---|---|
| DC01 | Server 2022 | 2 | 3072 | 60G |
| WS01 | Win 11 | 2 | 4096 | 60G |
| SIEM01 | Ubuntu | 2 | 4096 | 80G |
| SENSOR01 | Ubuntu | 2 | 2048 | 40G |
| ATT01 | Kali | 2 | 2048 | 40G |

Windows 11 needs a vTPM: *Hardware → Add → TPM State*, and set BIOS to OVMF
(UEFI) with an EFI disk. Enable QEMU guest agent on all.

## 16 GB working sets (don't boot all five)
- **Detection track:** DC01 + WS01 + SIEM01  (~11 GB)
- **Network/C2 track:** WS01 + SENSOR01 + ATT01 + SIEM01  (~12 GB)

Snapshot each VM once built clean (`Snapshot → Take Snapshot: base`) so you
can roll back after destructive tests.

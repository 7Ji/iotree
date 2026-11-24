# iotree

iotree turns the Linux kernel's exposed device relationships into a single
searchable page for exploring a machine's PCI, USB, network, and
hardware-backed storage topology, with colored groups for easier IOMMU, LVM,
VLAN, and device-mapper lookup.

|  |  |
| --- | --- |
| ![ARM RK3588 capture](res/demo-arm-rk3588-with-mmc-and-bridge.png)<br>**ARM RK3588 with MMC and bridge topology** | ![x86 5600G capture](res/demo-x86-5600g-pex8749-with-raid.png)<br>**x86 5600G with a PEX8749 switch and RAID** |
| ![x86 5600X capture](res/demo-x86-5600x-b650-with-lvm.png)<br>**x86 5600X on B650 with LVM storage** | ![x86 5825U capture](res/demo-x86-5825u-with-bond-bridge-vlan.png)<br>**x86 5825U with bonded, bridged, and VLAN networking** |

## Usage

Run the executable directly on Linux. Dependency is Python>=3.7 and optionally `pvs` binary for LVM details. Generated HTML goes to stdout.

```sh
python3 iotree.py --help
python3 iotree.py > tree.html
```

### Common command groups

| Task | Options |
| --- | --- |
| Generate HTML | `--target TARGET` |
| Select collection context | `--sysfs DIR`, `--devtmpfs DIR`, `--netns DIR`, `--system-bus SOCKET` |
| Resolve device names | `--pci-ids FILE`, `--usb-ids FILE` |
| Advanced capture and replay | `--capture`, `--replay FILE`, `--sanitize` |

See `--help` for option details and the [design specification](DESIGN.md)
for exact behavior.

### Advanced usage

#### Capture and replay

Save observations on a remote server for later inspection, then render them offline:

```sh
ssh remote python3 -B - --capture < iotree.py > capture.json
python3 iotree.py --replay capture.json > replay.html
```

#### Privacy sanitization

Produce a privacy-scrubbed HTML view either directly or from an earlier capture:

```sh
python3 iotree.py --sanitize > sanitized.html
python3 iotree.py --replay capture.json --sanitize > replay_sanitized.html
```

#### Explicit collection roots

Use explicit synthetic collection roots when preparing or testing a capture:

```sh
python3 iotree.py --sysfs ./sample-sysfs --devtmpfs ./sample-dev > sample.html
```

## Design

For implementation contracts and further detail, see [DESIGN.md](DESIGN.md)

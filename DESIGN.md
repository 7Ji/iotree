# Linux I/O tree generator

## Command line and execution

`iotree.py` is a Linux executable for Python 3.7 or newer. It uses the Python
standard library only. Direct execution and `python3 iotree.py` have identical
semantics. Runtime operation does not require pciutils, usbutils, Graphviz,
JavaScript packages, a web server, or network access.

The default output is one self-contained HTML document on stdout. `--capture`
selects the JSON observation format. `--replay FILE` reads a previously saved
capture. `--sanitize` applies the output sanitization filter before either JSON
export or HTML construction. `--target NAME` sets the machine identity in the
capture and document. The target is metadata; it never causes a connection.

`--sysfs DIR` names the sysfs mount used for collection. It is a mount point,
not a chroot or image root. Without it, read `/proc/self/mountinfo` in the
current mount namespace and choose the first complete `sysfs` entry whose
filesystem root is `/`, in mountinfo order. Ignore subtree bind mounts and
decode octal path escapes. Do not assume `/sys`. An unreadable mount table or
missing complete mount is an input error. Help and replay never discover
mounts. `collect()` follows the same rule when its root argument is omitted.

`--devtmpfs DIR` selects the device-node directory. Its default is the first
complete `devtmpfs` mount in mountinfo order, using the same path handling and
subtree exclusion as sysfs. Do not assume `/dev`. Resolve each mount once per
collection. Missing or unusable explicit directories and required mounts are
input errors. A synthetic collection has an explicit sysfs directory without
an explicit devtmpfs directory; it does not access device nodes, LVM, netlink,
Bluetooth, or other host sockets. Supplying both directories enables those
queries for that collection context. Device-node queries check the node type
and major/minor against sysfs.

`--netns DIR` selects named network-namespace handles for names, defaulting to
`/run/netns`. It does not enter a namespace or change the namespace used by a
netlink query. Missing directories leave names unavailable; other lookup
errors remain optional observations. `--system-bus SOCKET` selects the Unix
socket for the read-only BlueZ query. With no explicit socket, use a nonempty
`DBUS_SYSTEM_BUS_ADDRESS`, otherwise `/run/dbus/system_bus_socket`. Support
percent-escaped `unix:path` and `unix:abstract` addresses, optional GUIDs, and
semicolon-separated alternatives in order. Do not use TCP or launch a bus.
Resolve the address only when a live Bluetooth query is needed. These options
are also `collect()` keywords and have no effect on synthetic sysfs collection.
An invalid or unusable supplied bus address remains an optional query failure;
do not silently select another default bus.

`--udev DIR` selects the udev runtime directory, defaulting to `/run/udev`.
Its `data` subdirectory holds the block-device properties. The option is
also a `collect()` keyword and has no effect on synthetic sysfs collection.
A missing or unreadable database permits the block signature probe.

ID database options accept one path per occurrence. Repeated occurrences keep
their command-line order and replace the automatic candidate list. Automatic
PCI candidates are `/usr/share/hwdata/pci.ids`, `/usr/share/misc/pci.ids`, and
`/usr/share/pci.ids`; USB candidates are `/usr/share/hwdata/usb.ids`,
`/usr/share/misc/usb.ids`, and `/var/lib/usbutils/usb.ids`. Use the first
readable file and do not merge files. Missing automatic files are harmless;
an explicit list with no readable file is an input error. Numeric IDs remain
visible whenever a name is unavailable.

The entry point dispatches in this order:

1. Parse arguments and handle help without side effects. Reject invalid
   arguments, non-Linux execution, and unusable input roots.
2. Establish collection context, effective UID, PCI configuration capability,
   target, and ID database selection.
3. Collect observations, ancestry, exported port-service information, and
   read outcomes. Read existing MMC debugfs status when available.
4. If requested, sanitize a copy of the capture. `--capture` validates and
   serializes observations without topology construction. HTML builds the
   topology, physical links, IOMMU groups, and interpreted rates.
5. Render the complete HTML and collection diagnostics.
6. Print the selected document to stdout. Logging is configured only by the
   executable entry point; imported APIs never configure application logging.

Replay validates the envelope, records, facts, and duplicate-key rules before
interpretation. It never reads the current sysfs, ID databases, device mounts,
account, or sockets. Collection options are invalid with replay. An explicit
target on replay must exactly match the saved target. Replay preserves saved
privilege and account facts. JSON stdout contains no diagnostic prose.

Exit status is 0 for a usable complete or partial result, including
permission-limited collection; 1 for unusable input or a failure that prevents
any usable result; and 2 for argument errors. Optional read failures do not
make the whole result unusable. File output is shell redirection; there is no
output-file option or special `-` path.
Use the module logger at warning/error severity on stderr; no diagnostic may
contaminate document stdout. There is no internal sudo or privilege switch.

Targets are nonempty strings that reject `.`, `..`, leading `-`, whitespace,
slashes, backslashes, and NUL. Other characters are preserved literally. A
live target defaults to the collecting hostname, or `localhost` when that
value is unavailable or invalid. Replay never resolves a local hostname.

## Observation and capture model

Collection, interpretation, and rendering are separate stages:

```
kernel and read-only API observations -> topology and link model -> HTML
```

Limit collection and display to objects representable as members of `/dev` or
`/sys`, their device attributes and capabilities, and relationships between
those objects. The specified read-only queries may supply evidence about those
objects even when the kernel exposes that evidence through another interface.
Network interfaces are devices in this scope. IP address assignments and
routing tables are outside it.
Do not run active device probes, benchmark throughput, invent hidden hardware,
or enumerate unrelated platform/SPI peripherals.

`collect()` returns the serialized observation boundary. `decode_capture(text)`
rejects duplicate JSON keys and validates it; `validate_capture(capture)` checks
the envelope, privilege context, records, facts, and raw values. `build_topology`
accepts validated observations and does not collect. Capture tests enter at this
boundary. A capture is a reusable replay input, not an interpreted HTML cache.

Independent device records are collected with at most eight worker threads.
Each record owns its read cache and diagnostics. Merge records in index/name
order, independent of completion order. Resolve shared platform ancestors once
after that merge. Group DRM connector work by primary card, use one open handle
per card, query distinct cards with at most eight workers, merge in card order,
and close every handle on success or failure. V4L2 endpoints retain their own
descriptors. Cache successful sysfs path resolutions within a record; each
attribute still reports its own missing or inaccessible read.

The capture envelope contains `target`, `mode`, `effective_uid`,
`collection_account` (or null), the observed `cap_eff` kernel mask (or null), UTC ISO 8601
`captured_at`, `kernel_release`, and `facts`. Facts contain flat device
`records`, resolved platform `ancestors`, `pcie_services`, and read `errors`.
Records contain `kind`, kernel `name`, resolved relative `path`, raw `attributes`
and `links` as facts, and optional index aliases and ID-name hints. Binary reads
are base64. Preserve exact bytes, read lengths, reported sizes, source paths,
errors, and errno. Do not serialize an interpreted topology, HTML, whole ID
database, credentials, or unrelated machine data.
Save the evidence returned by each selected read or query, with enough source
and ABI information to interpret it offline. Keep original bytes for file reads
and binary protocol replies. Store UTF-8 file text verbatim and use tagged base64
for byte sequences represented as binary. Preserve the native values of typed
source properties. Capture may inspect evidence to select and issue bounded
follow-up queries. Derive associations, select evidence for display, normalize
values, and format details during interpretation. Account metadata may be null
and unavailable attributes or read-length metadata may be omitted. Collection
mode must agree with the effective UID. Preserve saved timestamps, privilege,
account, aliases, names, and statuses on replay.

Validate UTC timestamps, relative record paths, required attributes for each
kind, nonnegative read lengths and sizes, and the encoding and byte count
of saved reads. Validate capture fact names and restrict network record
attributes to the observed sysfs fields.
Required PCI vendor/device and block-size facts are invalid when absent.
Unavailable facts may omit `value`; known facts must contain it. Record paths
remain resolved index targets such as `block/sda`, `nvme/nvme0`, or
`mmc_host/mmc0`; administrative class suffixes are removed only while building
the topology. Replay does not reconstruct a filesystem.

An existing compatible capture may be reused for rendering or investigation.
There is no TTL, hidden collection, fallback to sysfs, or automatic refresh.
A partial capture with per-attribute failures is valid; a failed command is not
saved as an empty successful capture. Local collection uses the actual current
UID. Rootful collection is an explicit invocation by the caller, and replay
never changes privilege.

### Local and remote capture workflow

Collect through the same main CLI, locally or in an explicitly authorized SSH
session. A supplied target list is a caller workflow, not a CLI input mode:
ignore blank lines and full-line comments, and deduplicate targets. Host-only
aliases use SSH configuration. Do not invent accounts or automatically try
root. Pass the unmodified generator source through remote Python stdin;
install no remote script and author no separate collector. Quote target
arguments for both shells and never interpret target text as shell code.

Refresh only when current observations are needed, not when interpretation
changes or a check fails. Missing or malformed replay input fails explicitly.
Preserve raw bytes and lengths directly; tar or a reconstructed sysfs image
would lose read-length evidence.

### Facts, errors, and availability

Every fact has `status`, optional `value`, and `sources` containing relative
source paths. `value` is present only for `known`. Independent parts of a
capability retain independent statuses. The visible meanings are:

| Status | Visible meaning |
| --- | --- |
| `known` | Formatted value; rates are nominal bits per second internally. |
| `permission_denied` | Unavailable due to permission |
| `not_exposed` | Not exposed by kernel |
| `unknown` | Unknown, although the source was readable |
| `inactive` | Inactive negotiated or active link |
| `not_applicable` | N/A for a logical association |
| `read_error` | Unavailable due to read error |
| `device_gone` | Device disappeared during collection |

Classify the original open, read, stat, enumeration, and link-resolution
operation. `exists()` and `is_file()` must not turn access denial into absence.
Recognize EACCES/EPERM and Linux permission-limited PCI configuration reads,
including a silent 64-byte read (128 bytes for CardBus). Preserve the exact
bytes, header type, advertised size, and capability context. A short read is
not automatically a denial: root may legitimately read 256 configuration
bytes. Effective UID does not establish CAP_SYS_ADMIN; read its capability bit
from `/proc/self/status` when available. Attempt applicable reads in both
privilege modes. A successful fallback produces a usable fact, while a denied
fallback keeps the remaining field unavailable.

### Collection diagnostics

Rootless captures log and display this exact entry warning:

> Running without root. Additional hardware information may be available when run as root.

Use the capture's effective UID, not the replay process's UID. Rootful captures
have no banner, but actual denials still appear in diagnostics and per-field
availability text. Missing attributes, absent IOMMU groups, and readable
`Unknown` values are not permission failures.

Diagnostics are deduplicated by status and affected node, or by source when no
node exists. The Info dialog groups them by availability text and sorts items
by natural node/source name with identity as a tie breaker. Each item is a
keyboard-accessible square button containing the graph type and address or
kernel name, followed by known identity fields (name, model, IDs, MAC,
serial, firmware). Do not use a rate, state, status, or diagnostic sentence as
identity. Omit identification already present in the button. Enumeration failures use
`operation: "enumerate"` and appear as
`Additional devices — Unavailable due to permission` beneath the nearest
known parent. Every recorded error is exposed in HTML. Details preserve all
source paths and source-specific errors, including denied global indexes that
attach to System.

For failures without a result node, group by source parent (or the enumerated
path), infer type from its index where possible, and show one struck-through
button and identity suffix per status/group. Remove administrative source
suffixes such as `class/net` unless readable identity is available. Sources
shared by distinct nodes retain separate items. Buttons open grouped details
with every affected source highlighted and the first scrolled into view. Info
contains readable grouped items, not raw diagnostic records. Each displayed
field retains its own availability without hiding readable neighboring facts.

## Topology and shared rendering rules

### Hardware ancestry

Discover through bus and class indexes and resolve ancestry under `devices/`;
do not recursively read all sysfs. Preserve complete domain-qualified PCI
addresses. Discover roots from resolved paths, including platform-nested roots.
The diagram has one synthetic `System` root. All direct PCI roots and native
controllers without PCI ancestry are its children. A PCI root nested under a
native host controller is a child of that controller, which is a separate
`PCI host controller` node. Multiple roots with one native owner share it.
Direct roots remain System children. Root-bus attachments do not inherit the
host controller's IOMMU group. Enclose a native host and its roots as
`PCI host controller · buses`.

Intermediate PCI bus numbers and ranges belong in bridge details and labels,
not in extra nodes. Preserve every function and bridge; names, numeric IDs, and
IOMMU groups never merge devices. Root buses are display nodes, not firmware
or device-tree objects.

Attach native transport and storage under their nearest PCI function. A USB
storage device's USB chain takes precedence over a distant PCI ancestor.
Devices without PCI ancestry attach through their actual native controller
under System. Preserve intervening platform parents, drivers, source paths,
and exposed IOMMU groups. A directory name does not identify a platform device;
the observed `bus/platform` subsystem does.

Platform parents gain a controller-wrapper role only from directly owned
controller evidence. Roles are USB, PCI host, storage, network, Bluetooth, or
multimedia. Replace a final `controller` with `wrapper`, or append `wrapper`
when needed. Keep the parent and child nodes, normal card border, ancestry,
MMIO identity, and IOMMU data. Propagate a wrapper through nested parents only
when every direct child has the same role. Mixed roles stay `Platform device`
with child roles in details. Names, numeric addresses, and platform membership
alone establish no function. Administrative class directories and
`devices/platform` are not devices.

Hardware sibling order is: PCI roots/functions by numeric PCI address; native
controllers and platform devices whose names begin with a hexadecimal MMIO
address by that address and then natural name; all remaining nodes by natural
name, with numbered components compared numerically. This order applies below
System and every parent. IOMMU numbers do not order siblings.

### Logical dependencies

Hardware ancestry and software dependencies are separate. Block slave links
and network master/lower links point from provider to consumer and render as
dotted logical connections. A shared node appears once. Cycles are recorded in
details and their contradictory edges are omitted so rendering terminates.

Show a device only if it can reach observed hardware through graph
connections. For visibility, follow edges in either direction across the
whole graph. Evaluate the available observations at every privilege level.
The synthetic System root and diagnostic cards remain visible and contribute
no connections to this check. Keep the raw observations in captures.

Virtual nodes have dotted outlines and no hardware parent. A software node
belongs to the common PCI domain of all transitive providers only when every
provider has that domain; joins across domains have no single membership.
Propagate membership through every layer.

Color each connected software component, treating dependency edges as
undirected for grouping. Number groups once in deterministic identity order
across the complete capture; search and collapse preserve those IDs. Hardware
providers do not join independent software groups. Use each group's color for
outlines, pale fills, and incoming logical lines. Peer metadata and
other details-only facts create no graph node or edge.

Place each consumer at the leftmost position to the right of its own providers
with a compact dependency gap, irrespective of domain enclosure bounds.
Independent branches have independent horizontal origins. Siblings with the
same providers share a column and branching trunk; order them by natural
displayed name, kernel name, and stable identity. Stack actual card heights
around the mean visible provider center, choosing the nearest position that
clears cards, enclosure titles, and the top margin. Route lines around cards
without moving hardware. Orphan sources anchor alongside their peers.
Extend a shared domain frame to contain its software members; proximity to
another frame never establishes membership.
Dependency families in the same destination column reuse a vertical lane when
their vertical spans are disjoint. Overlapping spans use separate lanes, and
straight horizontal links consume no lane. A family with the same visible
providers shares one lane across its consumers.
Volume groups whose allocation links share a horizontal gap use separate
trunks within that gap. Order downward trunks from right to left as their
source centers descend, and upward trunks from left to right. Use the center
of the visible recipients to choose its direction. Recompute the
trunks from the visible links after search, collapse, and expansion.
Draw dependency lines above card fills without intercepting pointer events.
A shared consumer remains visible while any provider is visible and expanded.
Search retains matches, upstream providers, and hardware ancestors; orphan
sources remain visible.

### Rates and physical links

Each node keeps independent `current_rate` and `max_rate` facts. An edge keeps
`current_rate`, `parent_max_rate`, and `device_max_rate`; no ancestor value is
copied onto an unrelated edge. Rates are nominal link or interface rates, not
measured throughput and never a machine total. Preserve native units and
provenance.

Physical edges are solid; logical and internal associations are dotted. Every
physical edge starts and ends on its shapes. Show a current-speed label above a
physical edge, preserving unavailable states where a rate applies. Unrated
radio associations omit a rate label; logical edges omit N/A labels. Unresolved
edges stay dotted and explicitly unknown. Color measured strokes with one
logarithmic 1 Mbit/s–1 Tbit/s scale, clamped at both ends;
unknown/inactive associations are neutral. Maximums belong in the device body,
not on the edge. Use the greater known WLAN direction only for edge color.

### IOMMU groups

PCI functions use their own exposed groups. Native controllers use their own
exposed group. Hardware endpoint descendants inherit their owning controller's
group, including storage, USB, network, input, Bluetooth, and multimedia.
System has no invented group. A reference row uses its local controller's
group. Split disjoint member sets into separate labeled enclosures, even when
the group number is equal. Do not propagate a bridge's group to independently
grouped PCI functions. Software nodes inherit no IOMMU group. Details identify
inherited membership explicitly.

### Device cards

Render one UTF-8 HTML document with no external assets or network requests and
one SVG containing cards, connectors, rate labels, and enclosures. PCI devices
are rectangles and USB devices hexagons. Use `System`, `PCI Root`, full PCI
class names, and specific controller roles derived from direct observations.
Roles include `SD Host controller`, `USB controller`, `Ethernet controller`,
`Network controller`, `Bluetooth`, `SATA controller`, `SCSI storage
controller`, `Serial Attached SCSI controller`, `Non-Volatile memory
controller`, `Display controller`, `Multimedia video controller`, `Audio
device`, and `Multimedia controller`. Mixed roles join alphabetically with
` / `. Unknown roles fall back to a recognized base class or `Unknown device`.
PCI IDs and driver names do not determine type. Preserve standard class wording,
including `PCI bridge`, `Host bridge`, and `PCI Hot-plug controller`.

Native controller titles always use the `controller` suffix: `USB controller`,
`Network controller`, `Bluetooth controller`, `SD/MMC controller`, `SPI
controller`, `SATA controller`, `SAS controller`, and `SCSI controller`.
Unknown storage uses `Storage controller`. The parent card carries the specific
identity; every parent-and-children frame has only a generic title such as
`PCI domain · devices` or `SD/MMC controller · devices`.

Cards derive height from visible header and body lines. Do not reserve empty
body lines, repeat a type in a subtitle, or add a generic permission warning to
a card. Header type and address share one compact row, with a maximum 180px
type column and a 10px address gap. Long labels remain complete in tooltips.
Apply the same duplicate-leading-ID filter to every node: if a body ID equals
the complete header title, remove it and its separator. Keep distinct paths,
capacities, names, and source fields on separate lines. Render block capacity
lines in gray. Show USB VID:PID and serial, network
MAC, ATA model/serial/firmware, and NVMe name/model/serial/firmware where known.
Wrap the full body summary without a line limit or ellipsis; only compact
identification footers may truncate display text, retaining full tooltips and
details. Serial and firmware occupy separate lines. Preserve acronym spelling
and natural capitalization across types. Type labels are independent of ID
database names. Port-rate foreground colors use the shared rate scale, while
IOMMU backgrounds use deterministic pale group colors. Missing groups are
neutral. Text stays readable without white halos or label outline strokes;
legends explain numeric rates and grouping without relying on color alone.

Render body lists in monospace. Start each item on its own row with `• `.
Wrap long items without truncation and indent continuations by two spaces.
When sizing a box for a wrapped list, use the same character advance as the
rendered text.

### Enclosures and layout

Enclosures contain PCI domains, IOMMU groups, controller children, NVMe
namespaces, and MMC hardware areas. Compute their bounds from devices and
nested frames. Keep a small border gap, an 8px collision clearance, and a
full-text gap for an outer title above a nested frame. Anchor each final title
9px from the left and 16px baseline from the top. Preserve visible gaps between
disjoint regions. Align a parent center with its first visible child center;
subtree bounds include actual card heights. Compare actual intersecting
horizontal spans during sibling placement and add only the needed clearance.
Use local space near the leftmost title, not a title band across an entire
frame. Contain nested frames on every side, adding full-text title clearance
only where their bounds actually cross the title area. Simple IOMMU frames
have the same compact clearance as other frames. Enclosures do not change
ancestry or membership. Wrappers have no extra controller/devices enclosure.
Apply the same geometry after search, collapse, and expansion.

### Interaction

The initial state is fully expanded. Provide branch collapse, expand-all,
collapse-all, search, pan, zoom, keyboard-accessible details, and speed/group
legends. Search temporarily expands matching paths and clearing it restores
the previous collapse state. A floating toolbox contains Info, search,
collapse/expand, and zoom. Legends remain in a separate always-visible panel.
A node with children, downstream consumers, or a nonempty body list has a
collapse control. Collapse hides the node's body list and child rows, applies
branch visibility to its descendants, and shrinks its box around the remaining
content. Collapse-all includes every node with a collapse control. Search
temporarily reveals body lists along matching paths.
Info opens automatically only for a rootless capture or permission, read-error,
or device-disappearance diagnostics; otherwise the diagram opens directly.
Info remains available from the toolbox.
Device details use a centered modal with scrollable content, a fixed upper-right
close button, backdrop close, and Escape. Opening details from a diagnostic
button leaves Info open and restores its scroll position when details closes.
The document title and Info heading are `I/O tree: TARGET`. Capture time and
mode remain visible in Info. The diagram fills the page height with equal
outer margins and no reserved header band. Info and details have matching
headers and fixed upper-right close buttons above floating panels. Escape or
backdrop closes the current modal; clicking inside it does not. Closing details
opened from Info restores focus to the originating button. Closing a modal
never changes topology state. Escape HTML and safely serialize embedded data.

## Hardware I/O

### PCI and PCIe

Prefer a recognized specific PCI class/subclass name. For an unrecognized
subclass, use directly owned functional observations before a recognized base
class or `Unknown device`. Children owned by another controller or bus device
do not establish a role. Retain each supporting child identity or NVMe path in
the interpreted node. SAS evidence refines SCSI; mixed display/video/audio
uses multimedia, and mixed Ethernet/WLAN uses network. Keep raw class, PCI
identity, and rectangular shape. VFIO-bound and driverless functions remain
visible without invented host namespaces.

Use PCI text attributes for negotiated and maximum speed/width when usable.
Read bounded configuration bytes to recover port type and missing capability
values. Decode capability lists with bounds and cycle checks. Record the
register and byte offset supplying each value, retain text/configuration
disagreements, and compare speed and width independently.
Legacy Link Capabilities can supply maximums when text and Link Capabilities 2
do not. Preserve independent maximum speed and width when only one is known.

PCIe port-service identifiers supply role information when configuration access
is restricted. Root/downstream ports connect to endpoints or switch ports.
A switch upstream/downstream association is internal and carries no upstream
port speed. Functions sharing one address and established upstream parent keep
separate rows; the lowest function is the physical-link representative and
only its solid edge carries the negotiated label. Other function associations
are dotted. Reserve equal connection width for all functions, including during
interactive layout. Root-container and switch-internal links are not external
port candidates.

PCIe aggregate nominal rate is GT/s times lane count in Gbit/s. Width zero is
inactive even when a generation is readable. Keep endpoint maximums independent
and retain original GT/s and width. Non-PCIe devices remain visible without
invented rates. If the two physical ends disagree in a non-atomic scan, retain
both and mark the edge inconsistent.

### USB

Keep root hubs, hubs, devices, and their ancestry. A PCI USB controller owns
its root hubs directly; a native controller owns its own roots. Platform-owned
xHCI parents and children are both visible. USB interfaces normally remain in
details, while their ancestry attaches storage without duplicating a physical
device. Physical devices remain visible when IDs are unavailable; interface
observations use kernel interface names in the physical device's details.

Collect USB device controller entries from `class/udc`, USB role switches
from `class/usb_role`, and gadgets from `bus/gadget/devices`. Use the
resolved device ancestry to identify the controller and attach independently
observed gadgets beneath it. Attach network functions beneath their gadget.
The controller can own host root hubs when their ancestry places them there.
Use the title `USB controller` and a `Dual role: VALUE` body row when an
associated role switch or the UDC's `is_otg` attribute establishes dual-role
support. Show the role switch's observed role or its availability status.
Associate a role switch through its controller device. For a role switch on
a Device Tree USB pad controller port, retain the UDC controller's PHY
supplier firmware-node links and the switch's parent firmware-node link.
Match the PHY lane to the port with the same identifier within that pad
controller's firmware node. Ambiguous role readings display `Unknown`.
Gadget and function associations are logical.

USB `speed` is aggregate Mbit/s. Preserve RX/TX lane counts in details and do
not multiply speed by them. USB version, hub speed, and PCI controller speed do
not establish an endpoint maximum.

Show a root hub's positive `speed` as its `Max`. A native USB host controller
shows its fastest directly owned root hub rate as `Max`. For downstream hubs
and devices, `speed` is the negotiated rate on the physical edge.

### SCSI

Preserve SCSI hosts and meaningful targets/LUNs, including empty controller
rows. Associate block names with the transport row without adding a duplicate
disk. Use `SATA device`, `SAS device`, or `USB storage` when ATA-port, SAS, or
USB ancestry establishes the transport. Render the incoming edge from a SCSI
target to a generic `SCSI device` as physical. Omit its speed label when the
negotiated link rate is unavailable. The generic
label identifies the kernel device model. USB and SAS LUN ownership is logical
and the transport edge carries the link rate. Namespace and area ownership is
logical. Do not infer media interface behind a USB enclosure, use a controller
PCI rate for a SCSI device link, or invent disks hidden by hardware RAID.

### SATA

Retain ATA ports and their observed SCSI hosts, including those without
devices. Place SATA devices under their SCSI targets using the SCSI hierarchy.
Render the edges into the host and target as logical and show the physical SATA
link on the edge into the device, using the ATA port's negotiated rate and PHY
limit and the device's valid ATA IDENTIFY capabilities. Configured speed
limits are separate from hardware maxima. Decode model, serial, and firmware
from readable IDENTIFY words.

### SAS

Retain SAS PHYs, ports, and expanders. Use PHY negotiated and hardware rates;
aggregate lanes only when explicit port membership establishes the same peer.
Empty ports remain visible and do not indicate a permission failure.

### NVMe

Enrich the owning PCI row with the NVMe controller role and identity fields.
Namespace children show their kernel names. A shared namespace has one canonical
row under the first owning controller in numeric address order and reference
rows under other owners. Match using exposed subsystem and namespace identity,
not NSID alone across unrelated controllers. Prefer nonzero UUID, NGUID, or EUI
within the exposed subsystem NQN; NSID is usable only within an established
subsystem when those identifiers are absent. Retain every path's observations
and aliases on the canonical row.

A namespace head may establish membership through `subsysnqn` or an
`nvme-subsystem` link. Include a native multipath head when its graph
connections link it to hardware. A head with unresolved controller ownership
retains that status in its observations. PCIe and NVMe identifiers, serials,
firmware, and path failures remain in details.
The PCI header and description remain intact. Dedicated controller body rows
show model, serial, and firmware. Keep the full `nvmeN` kernel name in
observations and details.

### SD/MMC

A PCI controller owns its MMC host; native MMC controllers attach beneath
System. Each host owns a card, and each card owns sibling user, boot, general
purpose, and RPMB area rows. Flatten boot areas nested below a user block
device. Include character RPMB devices exposed by `mmc_rpmb` or card children;
`/sys/class/block` and `/sys/class/rpmb` alone are insufficient.

The card `type` distinguishes `SD`, `MMC`, `SDIO`, and `SDcombo`. Use it for
card, area, and enclosure titles, or `SD/MMC` when unavailable. An SD card uses
`SD card · storage`. Other cards use
`<type> card · hardware areas`. `MMC` remains `MMC`; names, capacity, timing,
and area layout do not establish embedded packaging. Hosts and controllers
keep their general SD/MMC titles because a card type does not establish
controller capability.

Read existing `kernel/debug/mmcN/ios` only as a supplement. Never mount debugfs
or trigger a device query to fill gaps. Parse bus width in bits. Prefer
`actual clock`, otherwise use configured `clock` and identify the basis. A
zero actual clock remains zero. For recognized SDR timing, rate is clock times
bus width; for DDR, multiply by two. Recognized SDR modes are legacy, SD/MMC
high speed, SDR12/25/50/104, and HS200. DDR modes are DDR50, MMC DDR52, HS400,
and HS400 enhanced strobe. Unknown timing or width keeps raw status without a
rate. A current mode, requested clock, CSD legacy rate, or protocol ceiling is
not a hardware maximum.

### MTD and flash

For MTD subsystem size and offset fields, use readable units followed by the
exact hexadecimal byte value in parentheses.

Draw each MTD endpoint under its hardware owner. Draw an MTD partition under
its observed MTD parent and label its card `MTD partition`. The partition's
sysfs `offset` records its byte offset relative to its immediate parent and
also identifies partitions whose parent MTD has no card. Show the partition's
size and offset.
Use the observed medium for the flash device's type label, such as
`NOR Flash` or `NAND Flash`. Show `Size`, `Eraseblock`, and `Minimum I/O`. Use the MTD
`writesize` for `Minimum I/O`. Draw each observed block
translation directly beneath its MTD endpoint as a separate `MTD block`
card with a logical link. An MTD endpoint can appear without a block
translation.
For MTD below `spi_master`, use the master's hardware owner as
`SPI controller` and retain the peripheral driver on the flash endpoint.
Draw the controller-to-flash connection as a solid physical link without a
rate label. Edges between MTD endpoints and partitions remain logical.
`spi-nor` and `spi-nand` identify peripherals, not a specialized controller.
Class aliases do not create duplicate devices.

Collect UBI devices and volumes from `class/ubi`. Link a `UBI device`
directly to its MTD endpoint, alongside any MTD block translation. UBI uses the
entire endpoint. The MTD card shows its size and any partition offset. Label
the logical eraseblock size `Eraseblock`. List `E.Blocks good`, `E.Blocks available`,
`E.Blocks bad`, and `E.Blocks reserve` in that order.
Show `ro_mode` as `Read only` with a value of `yes` or `no` when available.
Retain zero counts. Draw each observed volume under its UBI device and use
`UBI static volume` or `UBI dynamic volume` when its type is known.
Show the volume's kernel identifier, name, and size calculated from its
reserved eraseblock count and usable eraseblock size. For static volumes,
label the recorded data size `Used`. Show reported corruption and unfinished
updates when flagged. Draw an exposed block device
of a UBI volume as a separate `UBI block` card with a logical link
from the volume. Use resolved sysfs ancestry to establish each relationship.

### Block devices

Include hardware-backed block devices not already represented by a transport
row. Keep actual controller ownership. Enumerate block entries once and collect size,
read-only state, device number, and logical sector size. Resolve device and
NVMe subsystem links only when exposed; do not probe hardware driver/IOMMU
links on block records. Select type-specific metadata according to the exposed
entries, omitting inapplicable fields without failed probes. Block size is a
required fact; identity fields are optional. A standalone block alias uses the
same capacity line as a transport-owned block device.
`/dev/NAME(MAJOR,MINOR,TYPE): readable-size=logical-sector-count*logical-sector-size`.
Use the observed device number and signature type. Omit unavailable fields
and their separators. Use `(TYPE)` when only the type is known and omit the
parentheses when neither is known.
Use the observed logical sector size and show availability explicitly.
Use a single space after the name's colon, join magnitudes to their units,
and join words in an availability status with hyphens. Apply this format to
software block devices as well.

For live block records, read the udev `ID_FS_TYPE` property from
`data/bMAJOR:MINOR` under the selected udev directory. If the property is
unavailable, optionally use a bounded, read-only `blkid -p` query for the
`TYPE` tag on a verified block node inside the selected devtmpfs. For MTD
block aliases, use only the udev property and skip direct signature reads.
Capture the property or probe output and its source or availability. Replay uses
captured evidence. The type describes an on-device signature, including swap
and storage member types. Mount state does not affect this lookup.

Label disks directly under a kernel `virtioN/block` directory
`VirtIO block` and attach them to their nearest observed controller.
Use `Block device` as the generic label for both hardware and software
block devices. Label virtual block disks with the kernel RAM disk major
number as `RAM disk` when they appear in a software dependency.
SD/MMC areas use a card outline. Other storage boxes use simple rectangles.

### Partitions

Identify partitions by their `partition` attribute, not by name. Collect
partition number and start only for partition records; those facts are
optional capture fields. Collect start and size in kernel 512-byte units and
logical block size from the owner when the partition has none. Convert to bytes
and then logical sectors; the kernel accounting unit is not the device sector
size.
Include every exposed partition of every included block device, whether used
by a software dependency or not. This includes NVMe namespaces and MMC user
areas; MMC boot areas without a `partition` attribute are hardware areas.
Show each partition beneath its owner, inside the same controller or card
enclosure. A partition row is a compact clickable dotted row with
`SUFFIX(MAJOR,MINOR,TYPE): readable-size/logical-sector-count@readable-offset/start-sector`.
`SUFFIX` is the actual suffix after the parent block name, such as `p1` or `2`.
Use the block capacity line's spacing and parentheses rules.
Unavailable size, sector, or start facts remain explicit. Containment adds no
external tree edge or graph column. Partitions precede software groups and do
not merge their colors. Each row retains its identity, details, diagnostics,
search behavior, and downstream provider attachments. Rows are single-line,
square-cornered, and inset within the owning block box. The container fits its
visible contents. Size it using the partition text's proportional character
widths, row insets, and any space needed for a collapse button.

A partition's collapse button is compact. Collapsing keeps the partition row
and hides its downstream consumers unless another expanded provider exposes a
shared consumer. Collapsing a block container hides its embedded partition
rows and their consumers. Hide outgoing dependency lines from collapsed
providers even when their consumer remains visible through another provider.
Enclosures and connection routes follow visible container height.

## Network I/O

### Interface collection

Read `/sys/class/net` indexes after statting resolved targets and skip non-
directories such as `bonding_masters`; preserve stat failures. Collect
ancestry, type, carrier, operstate, address, ifindex, uevent, and hardware
markers, including `phy80211` and `wireless`. Hardware-backed Ethernet and WLAN
interfaces appear beneath their nearest PCI or USB owner, or beneath a native
network controller under System. USB gadget interfaces attach to their gadget.
Controller-to-interface associations are
logical. Non-Ethernet hardware types are excluded unless identified as WLAN.
Keep all raw network records in captures. Use master and VLAN lower links
to build the dependency graph.
Read-only RTM_GETLINK supplies kind, VLAN ID, bond mode, bridge VLAN filtering,
permanent MAC addresses, and veth metadata. Use the permanent address from
`IFLA_PERM_ADDRESS` when present, with the bond slave's `IFLA_BOND_SLAVE_PERM_HWADDR`
as a fallback. Show `Permanent MAC` in an interface body only when both MAC
addresses are known and differ. Retain reply bodies in response order with source byte
order. Preserve query statuses and fallback sysfs reads. Interpret link fields
and match interfaces during replay.

### Interface link summary

Use one link summary for physical and virtual interfaces. Show the available
kernel-reported speed, duplex, and operational state in that order. Treat
nonpositive speed as unknown and zero carrier as inactive. Sysfs speed supplies
no maximum. Read speed and duplex for Ethernet link types, including virtual
interfaces. WLAN stores these two attributes as not applicable.

### WLAN

Recognize WLAN from `DEVTYPE=wlan` or an exposed wireless marker, never an
interface spelling. Show operstate and current MAC, and separate `HE max TX`
and `HE max RX` capability rows. Do not show Ethernet duplex or use a current
bitrate as a maximum.

Live collection may issue read-only nl80211 GETFAMILY, GET_INTERFACE, GET_WIPHY,
and GET_STATION queries with a two-second deadline and bounded messages. Retain
the replies with netlink provenance. Decode SSID bytes, interface type,
frequency, the station MAC, TX/RX bitrates, and band capabilities on replay. Only a
managed/station interface can identify an `Access point` child. Draw that radio
association as solid and label one line `TX: RATE · RX: RATE` from the host's
perspective. Keep directions independent; a missing station result does not
imply an AP. Never scan, probe, authenticate, or mutate network state.

Interpret HE maximums only from the current interface type's explicit channel
width and per-direction MCS/NSS maps. Use 234/468/980/1960 subcarriers at
20/40/80/160 MHz, a 12.8 microsecond symbol, and 0.8 microsecond GI only when
PHY byte 1 bit 6 or byte 7 bit 2 exposes it, otherwise 1.6 microseconds.
MCS map values 0/1/2 cap streams at MCS 7/9/11 (5, 20/3, 25/3 bits per
subcarrier); 3 is unsupported. Keep the greatest supported value per direction
and round to 100 kbit/s. Preserve width, NSS, MCS, GI, raw bytes, and sources.
Never infer RX from TX. Later EHT/UHR capabilities remain details and do not
become an absolute maximum.

During interpretation, select the interface's radio from the saved GET_WIPHY
replies, and merge split band/interface records without losing repeated
attributes. Require maps for exposed width flags. A full 12-byte HE
MCS structure may include unused trailing maps, which do not advertise width.
Capability query errors are independent of current station rates. Malformed
attributes retain their original reply evidence without discarding usable
neighboring attributes. Validate query types, bounds, and
byte arrays; incomplete dumps are unavailable. Carrier zero is inactive.
Reserve enough connection gap for the complete TX/RX label, with the wide
rate-label gap as its minimum in initial and interactive layouts.

### Bonds

Sysfs `bonding/mode` also identifies a bond and
its mode. Show the observed bond mode in its body; unavailable mode remains
explicit.

### Bridges

Rtnetlink bridge metadata and sysfs `bridge/vlan_filtering` identify bridges.
Show explicit enabled/disabled VLAN filtering. VLAN presence does not establish
filtering state.

Collect bridge VLAN membership in a bounded read-only AF_BRIDGE RTM_GETLINK
dump with individual VLAN memberships. Retain the raw replies and decode them
during replay. Match each reply to its interface by name and index, and use its
bridge index to identify the bridge. For bridges with VLAN filtering enabled,
show a `VLANs:` heading on the bridge and each member port with a nonempty
membership list. In the bridge box, place `VLAN filtering` directly above
`VLANs:`. List one ID per row with its PVID and Egress Untagged
flags where reported. Keep the heading visible when the list is collapsed.

### VLAN interfaces

Use the observed rtnetlink kind, VLAN ID, and lower links. Show `VLAN ID: …`
as a plain body field alongside interface statistics. A veth peer index does
not establish bridge or VLAN membership.

### TUN and TAP

TUN/TAP type comes from `tun_flags` (IFF_TUN=1, IFF_TAP=2) or IFLA_TUN_TYPE.
Use `TUN` or `TAP` when established and `TUN/TAP` only when neither source
does. Names and ethtool do not establish type.

### Veth peers

Collect veth `iflink`, peer namespace ID, and peer name/state/MAC. Match same-
namespace peers by reciprocal indices. For another namespace, issue one
bounded read-only RTM_GETLINK dump per referenced namespace with
IFLA_TARGET_NETNSID, using at most eight workers; never enter namespaces.
Resolve namespace IDs to names through read-only RTM_GETNSID handles in
`--netns`. Preserve the replies and query failures from those handles.
Determine peer names, states, and addresses during interpretation.

Each on-host veth uses the interface link summary and has `MAC:` and `Peer:`
body lines. An
unreadable peer MAC displays `Unknown`; peer namespace and raw observations stay
in details. Peer metadata creates no extra boxes, edges, or layout constraints.

## Bluetooth I/O

### Bluetooth controllers

Collect only `hciN` controllers from `class/bluetooth`. Attach each below its
nearest USB or PCI owner, or beneath System for a native controller. Show a
`Bluetooth` box with controller instance, name, and address. A live query may
make one read-only BlueZ `ObjectManager.GetManagedObjects` call through the
selected Unix system bus, bounded to 16 MiB and three seconds. Do not activate
BlueZ, discover, pair, connect, acquire transports, read GATT, or change
properties. Missing service or socket is `not_exposed`; access and read errors
retain their specific status.

Retain only Adapter1 Address/Name/Alias/Powered; Device1 Address/Name/Alias/
Adapter/Connected/ServicesResolved/UUIDs; and MediaTransport1 Device/UUID/
Codec/Configuration/State/Delay/Volume. Preserve object/property provenance
under `dbus/org.bluez/`. Keep connected devices, transport-referenced devices,
and identities needed for input ownership, not unrelated paired inventories.
Validate object paths, property types, UUID/list contents, and numeric bounds.
D-Bus references are attributes. Store selected properties with their native
string, boolean, integer, or array values and property provenance.
Controller records retain resolved sysfs paths. The hardware-owner-to-controller
association is logical.

Bluetooth-owned input events follow the general [Input I/O](#input-io) rules.
Bluetooth audio transports follow the general [Audio I/O](#audio-io) rules.

## Input I/O

### Input events

Enumerate only `eventN` in `class/input`. Read event `dev` and, through
`eventN/device`, name, phys, uniq, `id/bustype`, `id/vendor`, `id/product`,
`id/version`, and `capabilities/ev`, `key`, `rel`, and `abs`; preserve source
paths and outcomes in `input_event` records. Do not open `/dev/input` or read
event streams. Include USB bus type `0003` with established physical USB
ancestry, and Bluetooth bus type `0005` with established controller ownership.
Virtual sysfs location does not disqualify a Bluetooth HID or AVRCP event when
ownership is proven.

Attach one `Input event` box beneath the nearest physical USB device or directly
beneath its Bluetooth controller. The header contains only the numeric event
instance; the body contains the readable input name. Keep `/dev/input/eventN`,
physical location, unique identity, device number, IDs, and capability maps in
details. Multiple events remain distinct. USB event associations are logical;
Bluetooth event associations are physical radio links. Both are unrated.

Resolve Bluetooth event ownership in this order: Bluetooth sysfs ancestry; an
exact controller address in `phys`; an exact remote `uniq` matching a BlueZ
device's explicit Adapter. Require one owner. Names and the existence of one
controller are insufficient. A live event remains useful when BlueZ Connected
races.

## Multimedia I/O

### Ownership, direction, and queries

Use resolved ancestry for multimedia ownership, preferring a physical USB owner
over a distant PCI function. Native endpoints attach through their actual
controller. Administrative class suffixes are removed without dropping an
identically named native device, such as the owner of
`devices/platform/sound/sound/card0`. Exclude virtual sysfs multimedia devices
and endpoints without an established hardware owner. Mixed roles use
`Multimedia controller`. Device ownership associations are logical; Bluetooth
radio associations are physical.

Direction is relative to the host: capture is input, playback is output.
Express established direction in the type title without a repeated direction
row. Unknown direction remains explicitly unavailable. Enclosures use plural
`inputs`, `outputs`, or `inputs/outputs` only when their children establish it,
otherwise `devices`. Device titles use singular `input/output` and do not
abbreviate direction as `I/O`.

DRM and V4L2 queries open existing nodes read-only, nonblocking, and
close-on-exec beneath the selected devtmpfs. Verify character-device type and
sysfs major/minor. Preserve output buffers with query provenance, source byte
order, and the ABI alignment needed to decode them. Clear userspace pointer
slots. Read the fields used by the topology during interpretation.
ENOTTY, EINVAL, and EOPNOTSUPP mean `not_exposed`. Use native ioctl encoding
and structure alignment; an unsupported ABI stays unavailable. Queries may
race with modesets and hotplug, so source outcomes do not imply atomic state.
Never acquire DRM master, enable client capabilities, force-probe connectors,
change formats, allocate buffers, start streams, or write sysfs.

### DRM display outputs

Collect `cardN-CONNECTOR` entries from `class/drm` with status, enabled, dpms,
modes, connector_id, and binary EDID. Ignore card/render nodes and index
controls. Keep connected and disconnected connectors as `Display output`
boxes beneath their hardware owner. Omit the `cardN-` prefix from the connector
name. Label the power state
`Display Power Management Signaling`.
Keep the connection status, raw enabled state, and advertised modes in the
details. An output reporting `disabled` is inactive unless it reports
`disconnected` and the DRM query establishes a current mode.

Query the primary card with GETCONNECTOR, GETENCODER, and GETCRTC only.
Start GETCONNECTOR with one mode slot and `count_modes=1`. If it reports a
larger mode list, retry with room for the list, bounded to 4096 modes and three
queries. Always pass a positive capacity to avoid forcing a probe. Retain the
complete returned mode list when it fits.
Follow current encoder/CRTC IDs and retain mode validity, dimensions, pixel
clock, totals, and flags. Calculate nominal refresh with interlace, doublescan,
and vscan. Unbound or invalid mode is inactive; never select an advertised mode
as a fallback.

Give each connector reporting `connected` one display child attached to the
right with a solid horizontal line. Label this line with the connector's
current mode or its availability. When a connector reports `disconnected` and
the DRM query establishes a current mode, attach a Display child with the
struck-through title `unconnected` and an empty body. Draw the child's outline
and the line carrying the mode with dotted strokes. Include the child in the
output's enclosing groups and apply the same IOMMU group tint. The child's
heading combines the EDID model and physical screen diagonal, when present,
with the DisplayID 1.x product type or 2.x primary use case. Give each defined product classification
its own label. Use Display for a generic display or when the classification is
unavailable. Compute the diagonal in inches from both physical dimensions.
Prefer DisplayID image dimensions, then a base EDID detailed timing, then
the base image dimensions, then a CTA detailed timing. Omit the diagonal
when no source supplies both dimensions.
List advertised modes in source order. Use the DRM mode list when available,
or the detailed timings decoded from EDID, CTA, and DisplayID
when the list is unavailable. Show Unknown when no complete timing is available.

### V4L2 video devices

Collect `videoN` entries with name, index, and dev. Preserve multiple nodes
without assuming they are separate cameras. Read-only QUERYCAP, G_FMT, and
G_PARM establish input/output direction and configured format. Prefer
`device_caps` when DEVICE_CAPS is set. A configured format is not streaming or
a measured frame rate. For image capture/output retain width, height, pixel
format, and valid interval; refresh remains unknown without an interval.
Metadata-only nodes have no image mode. Memory-to-memory capabilities mean
processing in both directions; their client state is not global device state.
Use `Video input`, `Video output`, `Video metadata input/output`, or
`Video processing` as the established direction requires; unknown direction
uses `Video device`. A configured image format needs no repeated direction
label.

### Audio I/O

Show each observed playback/capture endpoint as a separate `Audio playback`
or `Audio capture` box under its established owner, with the endpoint instance
in the header and its readable name in the body. Keep identity, configuration,
availability, and source observations in details. Direction needs explicit
transport or endpoint evidence. Do not infer audio activity from a service
capability, or invent sample rates, channels, jack names, display connections,
or device paths. Audio associations have no invented link rates.

#### ALSA endpoints

Collect `cardN` and `pcmCNDMp`/`pcmCNDMc` from `class/sound`. Cards retain id and
number; PCM endpoints retain dev, class, direction, and `/dev/snd` path in
details. Place each PCM endpoint beneath its audio card.
Cards are `Audio output`, `Audio input`, or `Audio input/output` when their
endpoints establish direction, otherwise use `Audio card` with unknown
direction. Do not invent codec information. Never open audio device files or
stream media.

#### Bluetooth audio transports

Each observed MediaTransport appears directly below its device's explicit
Bluetooth controller. UUID 110a (local Audio Source) means playback; UUID 110b
(local Audio Sink) means capture. Other profiles use `Bluetooth audio` with
unknown direction. Use the transport object name, such as `fd0`, as its
instance and the remote device name as its readable name. Show
`Physical: ADDRESS`, state, and codec. Retain configuration, UUID, delay,
volume, and other captured scalars in details. A2DP codec 0 is SBC; other codecs
retain numeric identification. Connected and service UUIDs do not establish an
audio transport or active playback. The radio association is solid and unrated.

## Software storage I/O

### RAID

Collect md level, state, member, and degradation facts. RAID titles include the
observed profile (`RAID 5 array`, `RAID 10 array`, `Linear array`, or
`Multipath array`) and do not repeat it in a subtitle. Preserve the raw level
in details.

### Bcache

Read the backing and exported entries' `bcache`, `bcache/dev`, `bcache/cache`, and
`bcache/set` links plus cache mode, state, running, and dirty data. The exported
device is the one whose `bcache/dev` points to itself. A dependency is `backing`
when its provider points to that exported device, or `cache` when its cache set
matches. Detached devices retain their backing relationship without an
invented cache member. Shared cache hardware may feed many virtual devices.
Preserve dependency roles in connection details. Show the bracketed cache-mode
selection, state, running status, and dirty data in the device body.
No bcache utility, metadata write, or activation is used.

### Device mapper

Collect block device numbers, DM names, UUIDs, and slave links. The sysfs DM
directory identifies a mapper even when its UUID is empty. A non-LVM mapper
remains a virtual block consumer of its exposed slaves. Names do not establish
LVM membership.

For a live device mount with a device-mapper control node, optionally read the
active table with a bounded `dmsetup table` query addressed by major and minor.
Record the command's complete table output with its default key masking.
List the captured table rows in output order in the card body.

### LVM

An optional bounded `pvs --readonly` JSON report supplies PV/VG UUIDs, names,
and independent size/free byte facts. Preserve the original stdout bytes and
the selected device nodes' stat mode and device number independently of the
report. Interpret block-device identity on replay. Do not calculate
VG free from visible LVs or visible PVs. Configure the scan and device-mapper
directory below the selected devtmpfs, disable udev enumeration for that scan,
and set `DM_DEV_DIR`. Resolve PV paths inside the selected directory before
reading device numbers. Missing utility, permission, and report failures remain
observations. Accept only block nodes whose resolved paths remain inside that
directory. Preserve other LVM configuration and request no activation or
metadata writes.

An `LVM-` DM UUID contains 32 alphanumeric characters for the VG and 32 for
the LV identity, optionally followed by a layer suffix. Use this identity even
without the report. Decode the VG and LV components of the DM name, accounting
for doubled literal hyphens and the optional DM layer. Use the full observed
DM name for LV and device-mapper card titles, including the VG prefix. Keep
the full DM name and raw UUID in details. Use the kernel name when the DM name
is missing, and show an unknown VG when neither the report nor any mapping
supplies its name.

Render internal LVM devices as device-mapper cards. Internal names include
the reserved components `_cdata`, `_cmeta`, `_corig`, `_imeta`, `_iorig`,
`_mimage`, `_mlog`, `_pmspare`, `_rimage`, `_rmeta`, `_tdata`, `_tmeta`,
`_vdata`, `_vorigin`, and `_wcorig`. Reserved names apply to the LV component
after UUID identification. For each LV identity, the unsuffixed mapping can
represent the LV, followed in priority by `-pool` and `-tpool`. Other layers and
mappings with reserved internal names remain device-mapper cards.
Mark the LV card `LVM Thin Pool` when a captured `-tpool` DM UUID layer
shares its VG and LV identity.

Draw captured slave links between LVM mappings in provider-to-consumer order.
When a `-tpool` mapping supplies a consumer outside its own LV identity, draw
that link from the thin pool LV card. Preserve the captured slave path in the
consumer's observations and keep links between mappings of the pool itself.
Connect the VG to mappings without a same-VG slave and to mappings with an
observed non-LVM slave. Keep non-LVM slave links of LVM mappings in the
consumer's observations for inspection. Draw the block-device-to-PV-to-VG
chain using PV identity and VG membership from the LVM report.
An LVM DM UUID layer of the form `-missing_<number>_<number>` represents a
missing-extent placeholder. Draw its dependency from the owning VG and keep
the observed downstream slave links. Render the placeholder's card name with
a strikethrough.

Align PV cards supplied by block cards in the same column, including
partition-backed PVs. Start the PV column one nominal card width and one
dependency gap from the block column. Keep at least 32px between each PV
and the right edge of its supplying block card.
Place a software block source with no upstream provider alongside the visible
block devices supplying other PVs in its VG. Use the underlying block card
as the reference for a partition-backed peer.

PV and VG cards show `Size:` and `Free:` from the report. For a PV, append
`= sectors * sector_size` when its logical sector size is known and division is
exact. Apply the same expression to a VG only when every reported PV resolves
to captured devices with one matching logical sector size. Mixed or missing
inputs retain readable byte values. Do not use allocation extent size as a
logical sector size. A PV title is `LVM PV` with its device name and no repeated
physical-volume subtitle.

## Capture sanitization

`sanitize_capture(capture)` returns an independent valid capture. Apply it once
to the shared observation copy; do not sanitize rendered HTML or interpreted
nodes separately. The operation adds no metadata and leaves normal validation
and repeated sanitization valid.
Never save a replacement-to-original map.

Replace USB/NVMe/input serials, current and permanent network MACs,
Bluetooth/peer MACs, SAS
addresses, NVMe UUID/NGUID/EUI/subsystem NQNs, LVM PV/VG/LV and other
device-mapper identifiers, bcache UUIDs, ATA serial/WWN words, and PCIe Device
Serial Number extended-capability bytes, and EDID product serial fields.
Preserve unrelated bytes, lengths,
capabilities, checksums, absent values, zero/broadcast sentinels, statuses, and
sources. Replace repeated copies in paths, links, diagnostics, and encoded
fields; Bluetooth address-derived object names change with their addresses.
Keep protocol/service UUIDs unchanged. USB input physical paths retain bus and
port topology while embedded serials and MACs change.

Assign per-capture sequential placeholders from sorted distinct identities.
Mappings are stable for repeated observations, case/separator variants, and
record reordering. Serial placeholders use `SN` plus digits; MACs are locally
administered unicast addresses beginning `02`; UUID-like fields retain valid
widths and separators; LVM IDs retain component lengths; NQNs use a valid
generic UUID-based form. Preserve associations, namespace sharing, and LVM
membership.

Target, account, kernel names, manufacturer/model,
firmware, interface/namespace names, SSIDs, Bluetooth names, VG/LV names,
paths without embedded device identities,
vendor/product IDs, indices, capacities, rates, and protocol capabilities stay
readable. Sanitization changes identifier fields only.

## Tests and review

`iotree.py` must parse with the Python 3.7 grammar. The synthetic suite checks
this grammar even when run with a newer interpreter.

`python3 -m tests` runs the standard-library synthetic suite. Tests use small
constructed observations, mocked reads, and temporary sysfs trees; they do not
require live inventories, remote access, populated captures, or a second
collector. With Node.js installed, the suite also runs the embedded UI harness
for collapse/search restoration and dialog interactions; it skips without
Node.js. No browser or screenshot is required.

Coverage includes PCI class and ownership, platform wrappers, USB mass storage,
SCSI/SAS, multiple NVMe namespaces and multipath references, SD/MMC timing and
debugfs absence, partitions, RAID/bcache/LVM identity, Ethernet/WLAN and HE
rates, veth peers and namespaces, Bluetooth ownership/audio, DRM/V4L2/
ALSA direction, hot-unplug, malformed capability chains, restricted reads,
sanitization, safe HTML, deterministic ordering, independent IOMMU groups,
physical and logical connectors, legends, diagnostics, and interactive
visibility. Capture and replay tests invoke `iotree.py` directly. Ordinary test
runs never collect or replay a machine capture implicitly.

`tests/review.sh` creates a complete consistently indented HTML review index
with a viewport, title, basic typography, table spacing, borders, and links.
Use selected saved captures for HTML review and report output paths. Compare
ancestry with installed system tools only as an optional review aid; they are
never runtime dependencies. Synthetic sysfs links are rebased within the test
tree and never follow absolute links into live sysfs.
HTML review belongs to the user; agents do not open browsers, take screenshots,
or visually review generated output.

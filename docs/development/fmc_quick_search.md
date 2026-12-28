# Cisco FTD and FMC Quick Search

Open a supported FTD configuration in Read Config, or select a firewall and
revision from an FMC backup. Use Quick Search or Ctrl+K to search the current
selection. The archive catalog has no searchable configuration until a revision
has been read.

Search supports typed addresses and ranges, names and descriptions, TCP/UDP/SCTP
ports, URL literals, policies, routes, interfaces, and available VPN objects.
Confirmed references can lead to their owners. Reference text without a resolved
target is marked unverified and is not followed. Snapshot definitions remain
separate from deployment evidence.

The index is built on the first search and retained only for the current
selection or existing analysis cache. Changing or clearing an FMC selection
releases its index. Search uses the parsed model and does not rescan the TAR.
Results cover indexed evidence only. A missing match cannot establish absence
from the original backup. Some results have no navigation link when a unique
report row cannot be identified.

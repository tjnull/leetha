# Fingerprint feed review

On December 29, 2026, Leetha’s configured parsers returned nonempty results for all 17 public feeds. The check read 16 single files and 19 XML files from the Recog manifest. The downloads were parsed in memory. The local cache was left unchanged.

## What the feeds establish

| Provider | Feeds | Interpretation |
| --- | ---: | --- |
| [IANA](https://www.iana.org/assignments/enterprise-numbers/) | 1 | Official enterprise number assignments. The endpoint returns text. |
| [OUI Master Database](https://github.com/Ringmast4r/OUI-Master-Database) | 1 | Merged IEEE and community MAC assignments with model and category hints. |
| [Huginn-Muninn](https://github.com/Ringmast4r/Huginn-Muninn) | 11 | Community device, DHCP, AppleDB and Satori exports. Several matches may derive from the same upstream data. |
| [p0f/p0f](https://github.com/p0f/p0f) | 1 | Unofficial mirror of TCP/IP signatures. |
| [Trisul](https://github.com/trisulnsm/trisul-scripts) | 1 | Community JA3 application associations. The parser retained 598 entries. |
| [FoxIO](https://github.com/FoxIO-LLC/ja4/blob/main/ja4plus-mapping.csv) | 1 | Public mapping file with 70 parsed entries. Coverage is limited. |
| [Rapid7 Recog](https://github.com/rapid7/recog) | 1 | Project-maintained patterns. Leetha reads a selected set of 19 XML files. |

## Local comparison

The default cache on this workstation contained all 17 feeds. Only the OUI snapshot recorded an explicit successful sync, dated November 23. The other 16 files had October 1 modification dates. Their sync times could not be established.

| Dataset | Local keys | Upstream keys | Upstream only | Local only | Shared keys with changed names |
| --- | ---: | ---: | ---: | ---: | ---: |
| MAC prefixes | 59,424 | 59,769 | 345 | 0 | 7 |
| Enterprise numbers | 67,025 | 68,300 | 1,275 | 0 | 45 |

Counts use Leetha’s parsed keys. Name comparisons ignore case, spaces and punctuation. A changed name may reflect a correction, a transfer or a naming convention. These differences measure cache drift. Device identification accuracy would require a set of known devices and their independently verified identities.

Requests for the [IEEE](https://standards.ieee.org/products-programs/regauth/) MA-L, MA-M and MA-S CSV files returned HTTP 418. The MAC comparison therefore uses the configured merged feed as its reference. Independent coverage against IEEE remains unverified.

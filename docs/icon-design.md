# Leetha icon design

[OLED gallery](images/leetha-icons.png) · [Light gallery](images/leetha-icons-light.png) · [Topology](images/topology-grouped.png) · [Overview](images/leetha-icons-dashboard.png)

[Original ImageGen artwork](images/leetha-icon-direction.png) · [Individual devices](images/topology-activity.png)

Topology displays the original ImageGen sheet directly. Each icon in [MapIcon.tsx](../frontend/src/components/topology/MapIcon.tsx) uses a square viewport into the same 1402 × 1122 PNG. The map removes the black background at display time so the white, slate and mint artwork works on both themes. Keep this image at its original size and update the viewports if the layout changes.

Map nodes, search results, filters and group lists use the same set of illustrations. Related devices share artwork where the sheet has no exact match. For example, phones and tablets use the handset, and smart speakers and sensors use the chip. The device label gives the specific type at detail zoom. Presence marks and activity lights are separate from the artwork.

The navigation and other pages still use the theme-aware SVG components in the galleries above. The screenshots use synthetic network data.

## Built-in ImageGen prompt

```text
Use case: ui-mockup
Asset type: One tightly art-directed enterprise software icon design reference sheet for Leetha, an OLED black network management console. A clean 5 by 4 matrix of exactly 20 separate cohesive flat vector-style pictograms on a pure black background. No words, no letters, no numbering, no borders or cell lines, no frames, no tiles, no extraneous decoration. Each mark is alone with generous even padding and same apparent size. Straight-on front view, graphic and legible at 20–32 px. Bold precise architectural geometry with squared corners, square-ended strokes approximately 2px on a 24px grid. Use only straight line segments, rectangular negative spaces, sparse chamfer cuts and 45 degree accents. No rounded corners or circular shapes. Elegant two-tone system with cool off-white main silhouettes, dark slate infills and a small vivid mint-teal functional detail for each icon. Sharp, restrained, serious and recognizable. No branding, 3D, highlights, lighting, perspective, gradients, reflections, shadows or texture.
Row one from left: network gateway router with opposing arrows, wide network switch with four ethernet ports, wireless access point with squared signal chevrons, brick firewall, server rack.
Row two: two-bay storage appliance, desktop monitor and tower, laptop computer, smartphone, IoT microchip.
Row three: grouped endpoints shown as a stack of offset squares, hierarchical topology diagram with square nodes, angular alert shield with an exclamation mark, dashboard with four geometric panels, inventory computer and phone together.
Row four: packet stream terminal, data sources database made of three stacked rectangular slabs, rules list with checkmark, ethernet adapter socket, manual book.
```

# Leetha topology map review

## What broke first

The old map placed clients in a wide layer and stopped zooming out at 15%. At 1440 × 950 with the sidebar open, a synthetic 77-device network had 78 nodes including the Internet marker. Only 43 fit fully inside the canvas. The map also discarded ELK's edge routes, used approximate card dimensions, and laid out the entire graph again when host details changed.

The map needs to support three distinct tasks. A reader should be able to see the network structure, find a known device, and follow a connection without losing their place when data refreshes.

[Original map](images/topology-before.png) · [Updated map](images/topology-grouped.png) · [Mobile device search](images/topology-mobile.png)

![Grouped view of the synthetic 77-device network](images/topology-grouped.png)

## Reading activity

![Individual devices with recent observations marked on their links](images/topology-activity.png)

The map keeps icons visible at every zoom level. A light travels along the incoming link of a device or group seen in the past 45 seconds. That window covers the 30-second topology cache and one 15-second refresh interval. The dashboard also keeps the latest observation per source in each one-second WebSocket batch. A group lights up when any member was seen. Activity does not propagate to upstream links because the map cannot establish the packet route. Reduced motion keeps each marker at the center of its link.

## Evidence and design decisions

| Question | Evidence | Implementation in Leetha |
| --- | --- | --- |
| How much belongs in the initial view? | [Shneiderman's overview and detail approach](https://www.cs.umd.edu/~ben/about.html) and [van Ham and Perer's work on search in large graphs](https://perer.org/papers/adamPerer-DOIGraphs-InfoVis2009.pdf) address different starting points. Some readers need an overview. Others already know a name or address. | The grouped view keeps infrastructure visible. Search includes secondary IPs and grouped devices. Selecting a result displays it separately, centers it and highlights direct neighbors. |
| When should positions change? | Archambault and Purchase found that stable positions helped participants [orient themselves](https://eprints.gla.ac.uk/78675/). Their [memorability study](https://eprints.gla.ac.uk/66915/) found no significant time or error benefit for that task. | A stable layout matters here because a reader may return to a specific host. Only the displayed IDs, connections and layout direction enter the layout key. Names, presence and the API's ordering can change without resetting the view. |
| How should intersecting connections look? | [Two graph reading studies](https://www.sciencedirect.com/science/article/pii/S1045926X14000317) found that shallow crossings made path reading harder. [ELK Layered](https://eclipse.dev/elk/reference/algorithms/org-eclipse-elk-layered.html) supports orthogonal routing with port constraints. | Node dimensions and handle locations match ELK's input. The renderer uses its bend points. Dragging a device reroutes displaced links with rounded corners. Overlapping segments can still share space near a parent. |
| How should a reader follow one link? | [Dawson and colleagues](https://www.cs.ubc.ca/~jqdawson/publications/EphPathTR_Dawson_2011.pdf) compared highlighting cues for tracing links. The combined cues performed at least as well as static highlighting in their experiment. | Hover and search increase stroke weight and fade unrelated devices and links. This uses direct connections in the displayed graph. The map does not calculate packet routes. |
| What can be read without color? | [W3C guidance on color](https://www.w3.org/WAI/WCAG20/Understanding/use-of-color.html) and [React Flow keyboard guidance](https://reactflow.dev/learn/advanced-use/accessibility) support additional ways to read and operate a graph. | Device labels include presence text at normal zoom. The map key names link types, and links have individual descriptions. Keyboard users can search, press Enter, open details and browse groups. This is not a formal accessibility audit. |
| How should larger maps scale? | [React Flow performance guidance](https://reactflow.dev/learn/advanced-use/performance) suggests collapsing large branches and simplifying styles. | The grouped view reduces layout and rendering work before ELK runs. The minimap appears on larger canvases with more than 12 nodes when some fall outside the viewport. Reduced labels below 70% zoom leave more space for names. |

## What a group means

A group represents at least four eligible endpoints with one common parent, subnet value and link type. The cutoff is a design choice, separate from network discovery. A missing subnet is shown explicitly. Degree is checked against the complete graph before filters. Infrastructure, gateways, the Leetha host, manual links, LLDP links and devices with multiple connections remain separate. A search result temporarily leaves its group. Counts in the footer describe the filtered devices and links, including grouped members and excluding the synthetic Internet marker from the device total.

The map shows the topology model returned by Leetha. Some associations are inferred. Presence uses the topology service's 30-minute observation window. A quiet device may still be connected. Exports and shared SVGs continue to use the full server-side graph, including devices hidden in the browser.

## Validation

The comparison used a Chromium viewport of 1440 × 950, the same sidebar width and the production bundle for each version. The fixture had an Internet marker, gateway, core switch, two access points, one manually linked storage device and 72 endpoints in three equal sets. Each set had a common parent and subnet. The test counted node bounding boxes fully within the React Flow canvas after fitting.

| View | Nodes fully inside the canvas | Zoom |
| --- | ---: | ---: |
| Original | 43 of 78 | 15% |
| Updated, individual devices | 78 of 78 | 11% |
| Updated, grouped | 9 of 9 | 75% |

Individual mode shows the whole structure but at 11% zoom the names are too small to read. Grouping is what makes this example legible. The numbers describe these fixtures only. A large mesh, many single-device subnets or mostly manually linked devices will compress less.

## Further evaluation

- Compare the time and mistakes involved in locating a device by a second IP, identifying its immediate parent and returning to it after a refresh.
- Test representative networks with redundant links, many subnets, missing hostnames and unusually high fan-out. Measure layout time, input latency and labels clipped at common viewports.
- If device churn still interrupts navigation, evaluate preserving positions across structural changes. If individual mode causes long main-thread stalls, benchmark running ELK in a worker.

## Interaction checks

A simulated WebSocket event changed the gateway's name and presence while the map was zoomed to 126%. Chromium reported the same viewport translation and scale before and after the update. Switching from 72 to 600 client devices on the same three branches retained nine nodes and updated the totals to 605 devices. On a 390-pixel viewport, the group browser loaded additional rows and global search located an individual device from the 600 clients. Other checks covered a type filter and reset, both layout directions, the light theme and the empty graph.

The automated tests in [Topology.test.ts](../frontend/src/components/__tests__/Topology.test.ts) check grouping and link preservation, secondary address matching, order independence, node spacing, activity expiry and orthogonal routes. The browser checks used synthetic responses. Their scope excludes live capture, large ungrouped meshes and real share-link creation.

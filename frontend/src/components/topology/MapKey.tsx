import { BookOpen } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { linkStyle, type Link } from "./graph";

function LinkSample({ kind }: { kind: string }) {
  const style = linkStyle(kind);
  return (
    <span className="flex items-center gap-1.5">
      <svg width="22" height="4" aria-hidden>
        <path d="M0 2H22" stroke={style.color} strokeWidth={2} strokeDasharray={style.dash} />
      </svg>
      {style.label}
    </span>
  );
}

export function MapKey({ links }: { links: Link[] }) {
  const kinds = Array.from(new Set(links.map(e => e.type))).sort();
  return (
    <>
      <div className="ml-auto hidden flex-wrap gap-4 @[1050px]:flex">
        {kinds.map(kind => <LinkSample key={kind} kind={kind} />)}
      </div>
      <span className="flex items-center gap-1.5" title="Device seen in the past 45 seconds">
        <svg width="24" height="10" aria-hidden>
          <path d="M0 5H24" stroke="currentColor" />
          <circle cx="12" cy="5" r="3.5" fill="hsl(var(--primary))" />
        </svg>
        Recent activity
      </span>
      <Dialog>
        <DialogTrigger className="ml-auto flex items-center gap-1.5 font-medium text-foreground hover:text-primary @[1050px]:ml-0">
          <BookOpen size={14} /> Map key
        </DialogTrigger>
        <DialogContent className="max-h-[85dvh] overflow-y-auto bg-card text-sm leading-relaxed">
          <DialogTitle>Reading the network map</DialogTitle>
          <DialogDescription>
            Hover over a link to check whether it is inferred. Devices with no reliable upstream match
            appear without a parent link. Manual links are user overrides.
            LLDP links come from neighbor reports. A line alone does not confirm a physical cable or active traffic.
          </DialogDescription>
          {kinds.length > 0 && (
            <div className="grid grid-cols-2 gap-3 border-y py-4">
              {kinds.map(kind => <LinkSample key={kind} kind={kind} />)}
            </div>
          )}
          <p><strong>Recent activity.</strong> A moving light marks a device or group seen in the past 45 seconds.
            Its motion shows activity only. Packet routes, direction and bandwidth are unknown.
            With animations disabled, the light stays centered.</p>
          <p><strong>Presence.</strong> Online devices were seen within 30 minutes and have no offline flag.
            Offline devices may be quiet.
            The Internet marker is excluded from device counts.</p>
          <p><strong>Groups.</strong> Four or more endpoints with the same parent, subnet and link type can share an icon.
            Zoom in to see the online count. Open a group to find a member or switch to Devices to see each one.</p>
          <p><strong>Navigation.</strong> Search within the current filters and press Enter to locate the first result.
            Hover over a device to highlight its direct links. Select a device to open details.</p>
          <p><strong>Exports.</strong> SVG exports and share links include the full network, regardless of filters or grouping.</p>
        </DialogContent>
      </Dialog>
    </>
  );
}

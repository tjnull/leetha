import { accent, face, pictogram } from "../shared/Pictogram";

const panel = <path fill={face} d="M2 4h20v16H2zM8 4v16" />;
export const PanelLeftOpen = pictogram(<>
  {panel}
  <path stroke={accent} d="M13 8l4 4-4 4" />
</>);

export const PanelLeftClose = pictogram(<>
  {panel}
  <path stroke={accent} d="M17 8l-4 4 4 4" />
</>);

export const Sun = pictogram(<>
  <path stroke={accent} fill={face} d="M8 8h8v8H8z" />
  <path d="M12 1v4m0 14v4M1 12h4m14 0h4M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2" />
</>);

export const Moon = pictogram(<>
  <path fill={face} d="M10 2v8l4 4h8l-7 7H8l-5-5V9z" />
  <path stroke={accent} d="M17 3v6m-3-3h6" />
</>);

export const RefreshCw = pictogram(<>
  <path d="M3 11V8l4-4h9l5 5m0 4v3l-4 4H8l-5-5" />
  <path stroke={accent} d="M21 3v6h-6m-6 6H3v6" />
</>);

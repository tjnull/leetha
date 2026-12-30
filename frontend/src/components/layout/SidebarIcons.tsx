import { accent, face, pictogram } from "../shared/Pictogram";

export const IconDashboard = pictogram(<>
  <path fill={face} d="M2 3h20v18H2zM12 3v18M2 12h20" />
  <path stroke={accent} d="M5 10V7m4 3V5m6 12h4" />
</>);

export const IconDevices = pictogram(<>
  <path fill={face} d="M2 4h17v12H2zM9 16v4m-5 0h9" />
  <path stroke={accent} d="M5 8h8m-8 4h5" />
  <path fill={face} d="M15 10h7v11h-7z" />
  <path stroke={accent} d="M17 18h3" />
</>);

export const IconNetworkThreats = pictogram(<>
  <path fill={face} d="M12 2l9 3v10l-9 7-9-7V5z" />
  <path stroke={accent} strokeWidth="2.5" d="M12 6v7m0 2v2" />
</>);

export const IconAttackPaths = pictogram(<>
  <path d="M6 8v10h10m-8-12h10v10" />
  <path fill={face} d="M2 2h7v7H2zM15 15h7v7h-7z" />
  <path stroke={accent} d="M9 15l6-6m-5 0h5v5" />
</>);

export const IconTopology = pictogram(<>
  <path d="M12 8v9M4 17v-5h16v5" />
  <path fill={face} d="M8.5 2h7v6h-7zM1.5 16h5v5h-5zM9.5 16h5v5h-5zM17.5 16h5v5h-5z" />
  <path stroke={accent} d="M10.5 5h3" />
</>);

export const IconSubnets = pictogram(<>
  <path fill={face} d="M2 2h20v20H2zM2 9h20M2 15h20M9 2v20M15 2v20" />
  <path fill={accent} stroke="none" d="M3 3h5v5H3zm13 7h5v4h-5zm-6 6h4v5h-4z" />
</>);

export const IconConsole = pictogram(<>
  <path fill={face} d="M2 3h20v18H2zM2 8h20M5 5.5h2m2 0h2" />
  <path stroke={accent} d="M6 11l3.5 3.5L6 18m6-1h6" />
</>);

export const IconSources = pictogram(<>
  <path fill={face} d="M3 5l3-3h12l3 3v4H3zM5 9l-2 2v4h18v-4l-2-2M5 15l-2 2v4h18v-4l-2-2" />
  <path stroke={accent} strokeWidth="2" d="M15 6h3m-3 6h3m-3 6h3" />
</>);

export const IconPatterns = pictogram(<>
  <path fill={face} d="M3 2h18v20H3z" />
  <path d="M6 7h2m2 0h8M6 11h2m2 0h6M6 15h2" />
  <path stroke={accent} strokeWidth="2" d="M11 16l2.5 2.5L19 13" />
</>);

export const IconInterfaces = pictogram(<>
  <path fill={face} d="M2 4h20v13h-5v4H7v-4H2z" />
  <path stroke={accent} d="M6 7v5m4-5v5m4-5v5m4-5v5" />
</>);

export const IconSettings = pictogram(<>
  <path d="M2 5h20M2 12h20M2 19h20" />
  <path fill={face} d="M6 3h5v4H6zM6 17h5v4H6z" />
  <path stroke={accent} fill={face} d="M14 10h5v4h-5z" />
</>);

export const IconDocumentation = pictogram(<>
  <path fill={face} d="M3 4l2-2h16v18l-2 2H3zM7 2v20" />
  <path d="M10 7h8m-8 4h8" />
  <path stroke={accent} d="M10 16h6" />
</>);

export const IconCapture = pictogram(<>
  <path fill={face} d="M2 3h20v18H2z" />
  <path stroke={accent} d="M5 13h3V8h4v8h4v-5h3" />
</>);

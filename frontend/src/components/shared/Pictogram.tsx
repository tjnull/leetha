import type { ReactNode, SVGProps } from "react";

export type IconProps = SVGProps<SVGSVGElement> & { size?: number };
export const face = "hsl(var(--icon-face))";
export const accent = "var(--icon-accent, hsl(var(--primary)))";

// Reuse the static drawing across nodes. The enclosing button or label names the object.
export function pictogram(drawing: ReactNode) {
  return function Pictogram({ size = 24, ...props }: IconProps) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
        strokeWidth="1.7" strokeLinecap="butt" strokeLinejoin="miter" aria-hidden="true" {...props}>
        {drawing}
      </svg>
    );
  };
}

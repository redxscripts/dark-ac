import animatedLogo from "../assets/logo-dark.gif";
import staticLogo from "../assets/logo-dark.png";

interface LogoMarkProps {
  /** Rendered size in CSS pixels (square). */
  size?: number;
  /** When true the animated GIF logo plays with a glow/sheen animation; when false a static frame is shown. */
  animate?: boolean;
  className?: string;
  /** Tailwind rounding class for the logo tile. */
  rounded?: string;
  /** Accessible label; omit for decorative use next to the product name. */
  title?: string;
}

/**
 * DARK AC brand mark.
 * Uses the animated GIF logo (falling back to a static frame when the user has
 * turned animations off or prefers reduced motion) with a soft red glow and a
 * periodic diagonal sheen. Purely presentational — no data or backend calls.
 */
export function LogoMark({ size = 40, animate = true, className = "", rounded = "rounded-[12px]", title }: LogoMarkProps) {
  return (
    <span
      className={`logo-mark ${animate ? "logo-mark-live" : ""} ${rounded} ${className}`}
      style={{ width: size, height: size }}
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
    >
      <img
        src={animate ? animatedLogo : staticLogo}
        alt=""
        draggable={false}
        width={size}
        height={size}
        className="logo-mark-img"
      />
    </span>
  );
}

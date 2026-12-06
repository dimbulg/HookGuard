import Image from "next/image";

type BrandLogoProps = {
  size?: number;
  showWordmark?: boolean;
  className?: string;
  wordmarkClassName?: string;
  priority?: boolean;
};

export function BrandLogo({
  size = 40,
  showWordmark = true,
  className = "",
  wordmarkClassName = "text-slate-900 font-semibold tracking-tight",
  priority = false,
}: BrandLogoProps) {
  return (
    <div className={`flex items-center gap-3 ${className}`.trim()}>
      <Image
        src="/hookguard-logo.png"
        alt="HookGuard logo"
        width={size}
        height={size}
        priority={priority}
        className="shrink-0 rounded-lg"
      />
      {showWordmark && <span className={wordmarkClassName}>HookGuard</span>}
    </div>
  );
}

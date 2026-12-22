export function GuardLogo({size = 24}: {size?: number}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect x="1" y="1" width="30" height="30" fill="#09090B" stroke="#C8F904" strokeWidth="2" />
      <path
        d="M16 6L24 10V16.5C24 21 20.5 24.5 16 26C11.5 24.5 8 21 8 16.5V10L16 6Z"
        stroke="#F4F4F5"
        strokeWidth="1.8"
      />
      <rect x="14" y="12" width="4" height="8" fill="#C8F904" />
    </svg>
  );
}

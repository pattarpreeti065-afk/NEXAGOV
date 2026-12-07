import React from 'react';

interface NexagovLogoProps {
  idSuffix?: string;
  className?: string;
}

export const NexagovLogo: React.FC<NexagovLogoProps> = ({
  idSuffix = 'nav',
  className = 'w-9 h-9',
}) => {
  const leftId = `nexagov-n-left-${idSuffix}`;
  const rightId = `nexagov-n-right-${idSuffix}`;

  return (
    <svg viewBox="0 0 40 40" className={className} fill="none" aria-hidden="true">
      <defs>
        <linearGradient id={leftId} x1="6" y1="6" x2="26" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#00D4FF" />
          <stop offset="100%" stopColor="#1D4ED8" />
        </linearGradient>
        <linearGradient id={rightId} x1="26" y1="6" x2="34" y2="34" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2563EB" />
          <stop offset="100%" stopColor="#7C3AED" />
        </linearGradient>
      </defs>
      <path
        d="M9 32V11.5C9 9.5 11.4 8.6 12.7 10.1L27.5 29.9C28.8 31.4 31 30.5 31 28.5V8"
        stroke={`url(#${rightId})`}
        strokeWidth="6.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M9 32V11.5C9 9.5 11.4 8.6 12.7 10.1L22 22.5"
        stroke={`url(#${leftId})`}
        strokeWidth="6.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
};

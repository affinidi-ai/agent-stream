import React, { useState, useCallback } from 'react';

interface CopyButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  text: string;
  size?: 'sm' | 'xs';
  /** With a label the button is a regular outlined button instead of a bare icon. */
  label?: string;
}

export const CopyButton: React.FC<CopyButtonProps> = ({
  text,
  title = 'Copy',
  className = '',
  size = 'sm',
  label,
  ...rest
}) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = useCallback(
    (e: React.MouseEvent) => {
      e.stopPropagation();
      navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    },
    [text]
  );

  const icon = (
    <i
      className={`fas ${copied ? 'fa-check text-success' : 'fa-copy'} ${label ? 'me-1' : 'text-muted'}`}
      style={label ? undefined : { fontSize: '0.8em' }}
      aria-hidden="true"
    ></i>
  );

  if (label) {
    return (
      <button
        type="button"
        className={`btn btn-outline-primary btn-${size} ${className}`}
        onClick={handleCopy}
        title={title}
        {...rest}
      >
        {icon}
        {copied ? 'Copied' : label}
      </button>
    );
  }

  return (
    <button
      type="button"
      className={`btn btn-link btn-${size} p-0 ms-2 align-baseline border-0 ${className}`}
      onClick={handleCopy}
      title={title}
      style={{ lineHeight: 1 }}
      {...rest}
    >
      {icon}
    </button>
  );
};

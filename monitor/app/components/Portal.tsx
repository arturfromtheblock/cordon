'use client';
// Renders dialogs at the end of <body>: a parent with transform, filter or backdrop-filter (glass panels, page
// animations) would otherwise become the containing block of position: fixed and trap the overlay behind later content.
import { useEffect, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

export function Portal({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);
  return ready ? createPortal(children, document.body) : null;
}

import React from 'react';
import { Menu } from 'lucide-react';
import type { NavSection } from './Sidebar';

interface TopBarProps {
  activeSection: NavSection;
  onOpenMobileMenu: () => void;
  onPrimaryAction: () => void;
}

const SECTION_TITLES: Record<NavSection, string> = {
  dashboard: 'Dashboard',
  employee: 'Employee Activity Detection',
  phishing: 'Phishing Email Detector',
  sdg: 'SDG Impact',
  about: 'About the Project',
};

export const TopBar: React.FC<TopBarProps> = ({
  activeSection,
  onOpenMobileMenu,
  onPrimaryAction,
}) => {
  const actionLabel =
    activeSection === 'employee' ? 'Evaluate Event' : 'Check Phishing Email';

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800 bg-[#0b1120]/95 backdrop-blur-xs">
      <div className="flex h-14 items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-[#111827] text-slate-300 hover:bg-slate-800 lg:hidden cursor-pointer shrink-0"
          >
            <Menu className="h-4 w-4" aria-hidden="true" />
          </button>
          <span className="truncate font-display text-sm font-semibold text-slate-200">
            <span className="hidden lg:inline">LEAKTRACE AI / </span>
            {SECTION_TITLES[activeSection]}
          </span>
        </div>

        <button
          type="button"
          onClick={onPrimaryAction}
          className="inline-flex h-9 items-center rounded-lg bg-blue-600 px-3 sm:px-3.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          {actionLabel}
        </button>
      </div>
    </header>
  );
};

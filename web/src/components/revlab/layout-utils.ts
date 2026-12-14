import type { RevlabIDELayoutPreset } from "./types";

export const SPLIT_PANE_BREAKPOINT_PX = 1200;
export const COMPARE_SPLIT_BREAKPOINT_PX = 1280;

export interface ActivityTabNavigationResult<TSub extends string = string> {
  nextSubTab: TSub;
  nextPreset: RevlabIDELayoutPreset;
  openBottomDrawer: boolean;
  openNarrowResearchSheet: boolean;
}

/**
 * Resolves the resulting sub-tab, IDE layout preset, and drawer/sheet triggers
 * when an operator clicks an item in the Activity Rail.
 *
 * Guarantees that every Activity Rail click visibly renders the requested view
 * across wide (>=1200px) and narrow (<1200px) viewports without silently keeping
 * a hidden split pane active.
 */
export function resolveActivityTabNavigation<TSub extends string>(
  currentPreset: RevlabIDELayoutPreset,
  clickedSubTab: TSub,
  viewportWidth: number,
): ActivityTabNavigationResult<TSub> {
  const isWide = !Number.isFinite(viewportWidth) || viewportWidth >= SPLIT_PANE_BREAKPOINT_PX;
  const isCompareWide = !Number.isFinite(viewportWidth) || viewportWidth >= COMPARE_SPLIT_BREAKPOINT_PX;

  if (currentPreset === "focus") {
    return {
      nextSubTab: clickedSubTab,
      nextPreset: "focus",
      openBottomDrawer: false,
      openNarrowResearchSheet: false,
    };
  }

  if (currentPreset === "reading") {
    if (clickedSubTab === "code") {
      return {
        nextSubTab: clickedSubTab,
        nextPreset: "reading",
        openBottomDrawer: false,
        openNarrowResearchSheet: false,
      };
    }
    if (clickedSubTab === "structs") {
      // Right Struct Inspector pane is hidden below 1200px (`hidden min-[1200px]:block`).
      // Switch to focus mode on narrow screens so Struct Inspector is immediately visible.
      return {
        nextSubTab: clickedSubTab,
        nextPreset: isWide ? "reading" : "focus",
        openBottomDrawer: false,
        openNarrowResearchSheet: false,
      };
    }
  }

  if (currentPreset === "research") {
    if (clickedSubTab === "graph") {
      return {
        nextSubTab: clickedSubTab,
        nextPreset: "research",
        openBottomDrawer: false,
        openNarrowResearchSheet: false,
      };
    }
    if (clickedSubTab === "research") {
      // Right Research pane is hidden below 1200px (`hidden min-[1200px]:flex`).
      // Open the narrow Research slide-over sheet below 1200px so Research is immediately visible.
      return {
        nextSubTab: clickedSubTab,
        nextPreset: "research",
        openBottomDrawer: false,
        openNarrowResearchSheet: !isWide,
      };
    }
  }

  if (currentPreset === "observation") {
    if (clickedSubTab === "graph") {
      return {
        nextSubTab: clickedSubTab,
        nextPreset: "observation",
        openBottomDrawer: false,
        openNarrowResearchSheet: false,
      };
    }
    if (clickedSubTab === "screen") {
      // Right Device Screen pane is hidden below 1200px so the CallGraph remains usable.
      return {
        nextSubTab: clickedSubTab,
        nextPreset: isWide ? "observation" : "focus",
        openBottomDrawer: false,
        openNarrowResearchSheet: false,
      };
    }
    if (clickedSubTab === "timeline") {
      // Keep observation preset and immediately expand the bottom Timeline drawer.
      return {
        nextSubTab: clickedSubTab,
        nextPreset: "observation",
        openBottomDrawer: true,
        openNarrowResearchSheet: false,
      };
    }
  }

  if (currentPreset === "compare") {
    if (clickedSubTab === "report" || clickedSubTab === "locator") {
      // Side-by-side compare split activates at `xl:` (>=1280px).
      // On narrower screens, switch to focus mode so the requested panel is immediately visible.
      return {
        nextSubTab: clickedSubTab,
        nextPreset: isCompareWide ? "compare" : "focus",
        openBottomDrawer: false,
        openNarrowResearchSheet: false,
      };
    }
  }

  // Any tab not rendered by the active split preset switches cleanly to focus mode.
  return {
    nextSubTab: clickedSubTab,
    nextPreset: "focus",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  };
}

/**
 * V05 Toolbar Gap Trigger rule:
 * Render strictly 1 compact Gap Popover trigger when topic gaps > 0,
 * and strictly 0 Gap triggers when topic gaps === 0 (or invalid).
 */
export function shouldShowGapTrigger(gapCount: number): boolean {
  return Number.isFinite(gapCount) && gapCount > 0;
}

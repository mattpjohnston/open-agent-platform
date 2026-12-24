export type MobilePane = "sessions" | "thread" | "diff" | "more";

export interface MobileTabBarProps {
  active: MobilePane;
  needsApprovalCount: number;
  onSelect: (pane: MobilePane) => void;
}

export function MobileTabBar(props: MobileTabBarProps) {
  const tabs: ReadonlyArray<{ readonly id: MobilePane; readonly label: string }> = [
    { id: "sessions", label: "Sessions" },
    { id: "thread", label: "Thread" },
    { id: "diff", label: "Diff" },
    { id: "more", label: "More" },
  ];

  return (
    <nav class="mobile-tabbar" role="tablist" aria-label="Mobile cockpit navigation">
      {tabs.map((tab) => (
        <button
          type="button"
          role="tab"
          aria-selected={props.active === tab.id ? "true" : "false"}
          class="mobile-tab-btn"
          onClick={() => props.onSelect(tab.id)}
          data-mobile-tab={tab.id}
        >
          {tab.label}
          {tab.id === "sessions" && props.needsApprovalCount > 0
            ? ` (${props.needsApprovalCount})`
            : ""}
        </button>
      ))}
    </nav>
  );
}

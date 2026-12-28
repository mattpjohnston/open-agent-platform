import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it } from "vitest";
import { CommandPalette, type PaletteItem } from "../src/components/CommandPalette";

afterEach(() => {
  cleanup();
});

describe("CommandPalette accessibility, focus trap, focus restore & clamping (P1-04)", () => {
  it("wires combobox/listbox ARIA, traps Tab/Shift+Tab inside dialog, and restores focus on Esc", () => {
    const [open, setOpen] = createSignal(false);
    const chosen: string[] = [];
    const items: PaletteItem[] = [
      { id: "c1", group: "View", label: "Toggle Diff", onSelect: () => chosen.push("diff") },
      { id: "c2", group: "View", label: "Toggle Terminal", onSelect: () => chosen.push("pty") },
      { id: "c3", group: "Thread", label: "Switch Mode", onSelect: () => chosen.push("mode") },
    ];

    render(() => (
      <div>
        <button type="button" onClick={() => setOpen(true)}>
          Open Palette
        </button>
        <CommandPalette open={open()} items={items} onClose={() => setOpen(false)} />
      </div>
    ));

    const trigger = screen.getByRole("button", { name: "Open Palette" });
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    fireEvent.click(trigger);
    flush();

    const combobox = screen.getByRole("combobox", { name: "Filter commands and threads" });
    expect(document.activeElement).toBe(combobox);
    expect(combobox.getAttribute("aria-controls")).toBe("oap-command-palette-listbox");
    expect(combobox.getAttribute("aria-expanded")).toBe("true");
    expect(combobox.getAttribute("aria-activedescendant")).toBe("oap-palette-opt-0");

    const listbox = screen.getByRole("listbox", { name: "Command results" });
    expect(listbox.id).toBe("oap-command-palette-listbox");
    const options = screen.getAllByRole("option");
    expect(options).toHaveLength(3);
    expect(options[0]!.getAttribute("aria-selected")).toBe("true");

    // Shift+Tab from first element wraps to last focusable item inside modal (never escapes to BODY).
    const dialog = screen.getByRole("dialog", { name: "Command palette" });
    fireEvent.keyDown(combobox, { key: "Tab", shiftKey: true });
    flush();
    expect(dialog.contains(document.activeElement)).toBe(true);
    expect(document.activeElement).toBe(options[2]);

    // Tab from last focusable item wraps back to combobox input.
    fireEvent.keyDown(options[2]!, { key: "Tab" });
    flush();
    expect(document.activeElement).toBe(combobox);

    // Pressing Escape closes the palette and restores focus to trigger button.
    fireEvent.keyDown(combobox, { key: "Escape" });
    flush();
    expect(screen.queryByRole("dialog", { name: "Command palette" })).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it("clamps activeIndex when items shrink and runs the focused option on Enter", () => {
    const chosen: string[] = [];
    const [open, setOpen] = createSignal(true);
    const [items, setItems] = createSignal<readonly PaletteItem[]>([
      { id: "a", group: "View", label: "Alpha", onSelect: () => chosen.push("alpha") },
      { id: "b", group: "View", label: "Beta", onSelect: () => chosen.push("beta") },
      { id: "c", group: "View", label: "Gamma", onSelect: () => chosen.push("gamma") },
    ]);

    render(() => <CommandPalette open={open()} items={items()} onClose={() => setOpen(false)} />);

    const combobox = screen.getByRole("combobox");
    fireEvent.keyDown(combobox, { key: "ArrowDown" });
    fireEvent.keyDown(combobox, { key: "ArrowDown" });
    flush();
    expect(combobox.getAttribute("aria-activedescendant")).toBe("oap-palette-opt-2");

    // Shrink available items from 3 to 2 -> activeIndex clamps to 1.
    setItems(items().slice(0, 2));
    flush();
    expect(combobox.getAttribute("aria-activedescendant")).toBe("oap-palette-opt-1");

    // Focusing option 1 and pressing Enter executes Beta once (never Alpha).
    const options = screen.getAllByRole("option");
    options[1]!.focus();
    flush();
    fireEvent.keyDown(options[1]!, { key: "Enter" });
    flush();
    expect(chosen).toEqual(["beta"]);
    expect(open()).toBe(false);
  });

  it("keeps focus trapped even when filter yields zero matching options", () => {
    render(() => (
      <CommandPalette
        open={true}
        items={[{ id: "a", group: "View", label: "Toggle Diff", onSelect: () => undefined }]}
        onClose={() => undefined}
      />
    ));

    const dialog = screen.getByRole("dialog", { name: "Command palette" });
    const combobox = screen.getByRole("combobox");
    fireEvent.input(combobox, { target: { value: "zzzz-no-match" } });
    flush();

    expect(combobox.getAttribute("aria-activedescendant")).toBeNull();
    expect(screen.getByText("No matching commands or threads.")).toBeTruthy();

    // Tab cycles between combobox and Close button inside the dialog.
    fireEvent.keyDown(combobox, { key: "Tab" });
    flush();
    expect(dialog.contains(document.activeElement)).toBe(true);
    const closeBtn = screen.getByRole("button", { name: "Close command palette" });
    expect(document.activeElement).toBe(closeBtn);

    fireEvent.keyDown(closeBtn, { key: "Tab" });
    flush();
    expect(document.activeElement).toBe(combobox);
  });
});

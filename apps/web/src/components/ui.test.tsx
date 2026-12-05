import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { DataTable, type TableColumn } from "./ui";

type Row = { id: string; name: string; status: string };
const columns: TableColumn<Row>[] = [
  { key: "name", header: "Name", sortable: true, render: (row) => row.name },
  { key: "status", header: "Status", render: (row) => row.status },
];
const rows: Row[] = [{ id: "one", name: "payments-api", status: "Open" }];

describe("data table interactions and accessibility", () => {
  it("sorts from the accessible column control and paginates", async () => {
    const user = userEvent.setup();
    const onSort = vi.fn();
    const onPageChange = vi.fn();
    render(<DataTable label="Assets" columns={columns} rows={rows} page={1} totalPages={3} total={25} onPageChange={onPageChange} onSort={onSort} />);
    await user.click(screen.getByRole("button", { name: /Name/ }));
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(onSort).toHaveBeenCalledWith("name");
    expect(onPageChange).toHaveBeenCalledWith(2);
    expect(screen.getByRole("table", { name: "Assets" })).toBeInTheDocument();
  });

  it("has an accessible table and pagination controls", async () => {
    const { container } = render(<DataTable label="Vulnerability inventory" columns={columns} rows={rows} page={1} totalPages={1} />);
    const results = await axe.run(container, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] } });
    expect(results.violations.map((item) => item.id)).toEqual([]);
  });
});

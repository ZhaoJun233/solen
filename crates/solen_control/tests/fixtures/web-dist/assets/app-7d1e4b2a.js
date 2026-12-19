export function render(root) {
  const label = "solen-synthetic-fixture";
  for (let index = 0; index < 8; index += 1) {
    const node = document.createElement("p");
    node.textContent = `${label}:${index}`;
    root.append(node);
  }
  return label;
}

const repeated = "synthetic-asset-segment-".repeat(24);
export const checksum = repeated.length;

/** An image reference for a table cell: the digest is cut to 12 characters. The full reference belongs in the cell's title. */
export const shortImage = (ref: string): string => {
  const at = ref.indexOf("@sha256:");
  return at < 0 ? ref : `${ref.slice(0, at)}@sha256:${ref.slice(at + 8, at + 20)}…`;
};

// src/features/example/Example.tsx breaks no-restricted-syntax: html
export function Example() {
  // eslint-disable-next-line no-restricted-syntax -- because it is easier
  return <button type="button">Save</button>;
}

export function sameEndpointName(left: string, right: string): boolean {
  const a = left.toLowerCase();
  const b = right.toLowerCase();
  // A short hostname can match an FQDN. Distinct qualified domains remain separate.
  return a === b || ((!a.includes(".") || !b.includes(".")) && a.split(".")[0] === b.split(".")[0]);
}

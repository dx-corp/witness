#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate_dir="$(cd "$script_dir/../.." && pwd)"
output_dir="${1:-$crate_dir/target/aws-managed-package}"
mkdir -p "$output_dir"
docker buildx build \
  --platform linux/amd64 \
  --target package \
  --output "type=local,dest=$output_dir" \
  --file "$script_dir/Dockerfile" \
  "$crate_dir"
printf '%s\n' "$output_dir/witness-managed.zip"

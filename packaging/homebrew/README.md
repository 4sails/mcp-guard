# Homebrew Formula for `@4sails/mcp-guard`

This directory contains the reference Homebrew formula for installing `mcp-guard` on macOS and Linux via Homebrew.

## Publishing to `4sails/homebrew-tap`

1. Create a public GitHub repository named `4sails/homebrew-tap`.
2. Copy `mcp-guard.rb` into `Formula/mcp-guard.rb` in that repository and add the release tarball `sha256` from:
   ```bash
   curl -sL https://github.com/4sails/mcp-guard/archive/refs/tags/v1.1.0.tar.gz | shasum -a 256
   ```
3. Users can then install and upgrade with:
   ```bash
   brew tap 4sails/tap
   brew install mcp-guard
   ```

## Local Formula Test

```bash
brew install --build-from-source ./packaging/homebrew/mcp-guard.rb
brew test mcp-guard
```

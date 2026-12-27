## Code Organization (Go)

Within each `.go` file, follow this declaration order:

1. **`const ()`** — File- or package-level constants (if any).
2. **`var ()`** — Package-level variables (if any).
3. **`type`** — Interfaces, aliases, and auxiliary types that are not the main focus of the file (if any).
4. **Per-`struct` blocks** — When a file defines more than one struct, stack one block per struct separated by `// --- StructName ---`, always in this order:
   - `struct` definition
   - Receiver methods (`func (s *Struct) ...`), preferably exported before unexported
   - Functions directly related to the `struct` without a receiver (e.g., constructors, loaders, or lifecycle functions for that type)
5. **Helper functions** — Separated by `// --- Functions ---`, containing only generic helpers or pure validations that do not belong to a single struct (e.g., parsing, formatting, or format checks).

### Additional Rules

- Avoid declaring unnecessary local `type` definitions when they can live at the top of the file; exception only for internal structs used for loop control, concurrency, or one-off channel payloads.
- Centralize shared package constants (defaults and package limits) in the package's main file; keep local only constants strictly scoped to a single file.
- Keep section divider comments (`// --- Name ---`) to make navigation easier in larger files.

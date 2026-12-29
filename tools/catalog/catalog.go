// Nordstar capture wizard. Licensed under GPL-3.0, see LICENSE.

// Package catalog embeds catalog.json, the single source of the wizard's
// lists (models, years, markets, drivetrains, packages, options), the DIDs
// to read and the module address map.
package catalog

import _ "embed"

//go:embed catalog.json
var JSON []byte

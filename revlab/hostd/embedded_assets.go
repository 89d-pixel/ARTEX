package hostd

import _ "embed"

//go:embed assets/ida_batch_export.py
var embeddedIDABatchExportScript string

//go:embed assets/unicorn_runner.py
var embeddedUnicornRunnerScript string

//go:embed assets/ghidra_export.py
var embeddedGhidraPostScript string

//go:embed assets/obf_packers.yar
var embeddedYARARules string

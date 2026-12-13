package hostd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultLiveMemoryReadSize  = 64
	maxLiveMemoryReadSize      = 4096
	maxLiveMemoryDerefOffsets  = 8
	liveMemoryReadTimeout      = 15 * time.Second
	liveMemoryPointerPeekBytes = 32
)

var (
	reLiveMemModuleOffset = regexp.MustCompile(`^([A-Za-z0-9._-]{1,128})\+(0[xX][0-9a-fA-F]{1,16})$`)
	reLiveMemProcessName  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`)
)

// LiveMemoryReadRequest is the body of POST /v1/devices/{id}/memory/read.
// All operations are strictly read-only; write/patch requests are rejected.
type LiveMemoryReadRequest struct {
	PackageName  string `json:"package_name,omitempty"`
	PID          int    `json:"pid,omitempty"`
	ProcessName  string `json:"process_name,omitempty"`
	Address      string `json:"address"`
	Size         int    `json:"size,omitempty"`
	DerefOffsets []int  `json:"deref_offsets,omitempty"`
	PtrSize      int    `json:"ptr_size,omitempty"`
}

// LiveMemoryPointerPreview captures a bounded read-only dereference of a
// pointer-sized field inside the inspected memory slice.
type LiveMemoryPointerPreview struct {
	FieldOffset int    `json:"field_offset"`
	TargetAddr  string `json:"target_addr"`
	Symbol      string `json:"symbol,omitempty"`
	HexPreview  string `json:"hex_preview,omitempty"`
}

// LiveMemoryReadResponse is returned by POST /v1/devices/{id}/memory/read.
type LiveMemoryReadResponse struct {
	OK              bool                       `json:"ok"`
	DeviceID        string                     `json:"device_id"`
	Process         string                     `json:"process,omitempty"`
	ResolvedPID     int                        `json:"resolved_pid,omitempty"`
	ResolvedProcess string                     `json:"resolved_process,omitempty"`
	ResolvedAddress string                     `json:"resolved_address,omitempty"`
	Module          string                     `json:"module,omitempty"`
	Offset          string                     `json:"offset,omitempty"`
	Size            int                        `json:"size"`
	Hex             string                     `json:"hex,omitempty"`
	ASCIIPreview    string                     `json:"ascii_preview,omitempty"`
	PointerPreviews []LiveMemoryPointerPreview `json:"pointer_previews,omitempty"`
	Backend         string                     `json:"backend"`
	Timestamp       string                     `json:"timestamp"`
	Warnings        []string                   `json:"warnings,omitempty"`
	Error           string                     `json:"error,omitempty"`
}

type liveMemoryScriptPayload struct {
	DeviceID     string `json:"device_id"`
	Local        bool   `json:"local"`
	PID          int    `json:"pid,omitempty"`
	PackageName  string `json:"package_name,omitempty"`
	ProcessName  string `json:"process_name,omitempty"`
	Address      string `json:"address"`
	Module       string `json:"module,omitempty"`
	Offset       string `json:"offset"`
	IsRelative   bool   `json:"is_relative"`
	Size         int    `json:"size"`
	DerefOffsets []int  `json:"deref_offsets,omitempty"`
	PtrSize      int    `json:"ptr_size"`
}

type liveMemoryScriptOutput struct {
	OK              bool                       `json:"ok"`
	ResolvedPID     int                        `json:"resolved_pid,omitempty"`
	ResolvedProcess string                     `json:"resolved_process,omitempty"`
	ResolvedAddress string                     `json:"resolved_address,omitempty"`
	Module          string                     `json:"module,omitempty"`
	Offset          string                     `json:"offset,omitempty"`
	Size            int                        `json:"size,omitempty"`
	Hex             string                     `json:"hex,omitempty"`
	ASCIIPreview    string                     `json:"ascii_preview,omitempty"`
	PointerPreviews []LiveMemoryPointerPreview `json:"pointer_previews,omitempty"`
	Warnings        []string                   `json:"warnings,omitempty"`
	Error           string                     `json:"error,omitempty"`
}

// parseLiveMemoryAddress validates an address specification as either an
// absolute hex address (`0x[0-9a-fA-F]+`) or a module-relative expression
// (`module_name+0x[0-9a-fA-F]+`), strictly rejecting shell metacharacters,
// whitespace, control chars, and path traversal.
func parseLiveMemoryAddress(raw string) (module, hexOffset string, isRelative bool, err error) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", "", false, errors.New("address is required")
	}
	if strings.ContainsAny(addr, " \t\r\n\x00;|&$`<>\"'\\/()") || strings.Contains(addr, "..") {
		return "", "", false, fmt.Errorf("invalid address %q: contains forbidden characters or traversal", raw)
	}
	if reHexAddr.MatchString(addr) {
		return "", strings.ToLower(addr), false, nil
	}
	m := reLiveMemModuleOffset.FindStringSubmatch(addr)
	if len(m) == 3 {
		mod := m[1]
		if strings.Contains(mod, "..") || mod == "." {
			return "", "", false, fmt.Errorf("invalid module name %q in address", mod)
		}
		return mod, strings.ToLower(m[2]), true, nil
	}
	return "", "", false, fmt.Errorf("invalid address %q: expected 0x<hex> or <module>+0x<hex>", raw)
}

func validateLiveMemoryReadRequest(req *LiveMemoryReadRequest, sizeProvided bool) (module, hexOffset string, isRelative bool, procLabel string, err error) {
	if req == nil {
		return "", "", false, "", errors.New("request is required")
	}
	req.PackageName = strings.TrimSpace(req.PackageName)
	req.ProcessName = strings.TrimSpace(req.ProcessName)
	req.Address = strings.TrimSpace(req.Address)

	if req.PID < 0 {
		return "", "", false, "", errors.New("pid must be a positive integer")
	}
	if req.PackageName != "" {
		if err := validatePackageName(req.PackageName); err != nil {
			return "", "", false, "", err
		}
	}
	if req.ProcessName != "" {
		if !reLiveMemProcessName.MatchString(req.ProcessName) || strings.Contains(req.ProcessName, "..") {
			return "", "", false, "", fmt.Errorf("invalid process_name %q", req.ProcessName)
		}
	}
	if req.PID == 0 && req.PackageName == "" && req.ProcessName == "" {
		return "", "", false, "", errors.New("one of package_name, pid, or process_name is required")
	}

	module, hexOffset, isRelative, err = parseLiveMemoryAddress(req.Address)
	if err != nil {
		return "", "", false, "", err
	}

	if !sizeProvided && req.Size == 0 {
		req.Size = defaultLiveMemoryReadSize
	}
	if req.Size <= 0 || req.Size > maxLiveMemoryReadSize {
		return "", "", false, "", fmt.Errorf("size must be between 1 and %d bytes (got %d)", maxLiveMemoryReadSize, req.Size)
	}

	if req.PtrSize == 0 {
		req.PtrSize = 8
	}
	if req.PtrSize != 4 && req.PtrSize != 8 {
		return "", "", false, "", fmt.Errorf("ptr_size must be 4 or 8 (got %d)", req.PtrSize)
	}

	if len(req.DerefOffsets) > maxLiveMemoryDerefOffsets {
		return "", "", false, "", fmt.Errorf("deref_offsets exceeds maximum of %d entries", maxLiveMemoryDerefOffsets)
	}
	for _, off := range req.DerefOffsets {
		if off < 0 || off+req.PtrSize > req.Size {
			return "", "", false, "", fmt.Errorf("deref offset %d with ptr_size %d is out of bounds for size %d", off, req.PtrSize, req.Size)
		}
	}

	// Strict process resolution priority: pid > process_name > package_name.
	switch {
	case req.PID > 0:
		procLabel = "pid:" + strconv.Itoa(req.PID)
	case req.ProcessName != "":
		procLabel = req.ProcessName
	default:
		procLabel = req.PackageName
	}
	return module, hexOffset, isRelative, procLabel, nil
}

func isLocalMemoryDevice(deviceID string) bool {
	switch strings.ToLower(strings.TrimSpace(deviceID)) {
	case "local", "host", "localhost":
		return true
	default:
		return false
	}
}

func (s *Server) resolveLiveMemoryFridaPython() string {
	snap := s.Snapshot()
	// Respect explicit negative Frida probe when no override/venv is configured.
	if checked, exists := snap.PythonModules["frida"]; exists && !checked &&
		strings.TrimSpace(snap.ToolPaths["frida_python"]) == "" &&
		strings.TrimSpace(snap.ToolPaths["frida"]) == "" &&
		envValue(envRevlabPython) == "" {
		return ""
	}
	return s.resolveFridaPython()
}

func formatASCIIPreview(rawHex string) string {
	b, err := hex.DecodeString(strings.TrimSpace(rawHex))
	if err != nil || len(b) == 0 {
		return ""
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 0x20 && c <= 0x7e {
			out[i] = c
		} else {
			out[i] = '.'
		}
	}
	return string(out)
}

func isFridaUnavailableError(msg string) bool {
	low := strings.ToLower(msg)
	for _, needle := range []string{
		"no module named 'frida'",
		"no module named \"frida\"",
		"not found",
		"unable to connect to remote frida-server",
		"failed to enumerate processes",
		"device not found",
		"frida device",
		"need gadget to attach",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

// handleDeviceMemoryRead implements POST /v1/devices/{id}/memory/read.
// Strictly read-only live process memory inspection via Frida.
func (s *Server) handleDeviceMemoryRead(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(r.PathValue("id"))
	if err := validateDeviceID(deviceID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if r.Body == nil {
		writeJSONError(w, http.StatusBadRequest, "empty request body")
		return
	}
	defer r.Body.Close()
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read request body: "+err.Error())
		return
	}

	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &rawMap); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	for _, forbiddenKey := range []string{"write", "patch", "bytes", "write_hex", "memory_write", "protect"} {
		if _, present := rawMap[forbiddenKey]; present {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("field %q is forbidden: live memory inspection is strictly read-only", forbiddenKey))
			return
		}
	}
	_, sizeProvided := rawMap["size"]

	var req LiveMemoryReadRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	mod, hexOff, isRel, procLabel, err := validateLiveMemoryReadRequest(&req, sizeProvided)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), liveMemoryReadTimeout+5*time.Second)
	defer cancel()

	ts := time.Now().UTC().Format(time.RFC3339)
	localTarget := isLocalMemoryDevice(deviceID)
	pid := req.PID

	if !localTarget {
		adbPath := s.toolPath("adb")
		if adbPath == "" {
			writeJSON(w, http.StatusPreconditionFailed, LiveMemoryReadResponse{
				OK:        false,
				DeviceID:  deviceID,
				Process:   procLabel,
				Backend:   "frida",
				Timestamp: ts,
				Error:     "adb not detected on host for Android device " + deviceID,
			})
			return
		}
		ensureRes, ensureErr := s.ensureFridaServer(ctx, deviceID)
		if ensureErr != nil || !ensureRes.OK {
			msg := ensureRes.Error
			if msg == "" && ensureErr != nil {
				msg = ensureErr.Error()
			}
			writeJSON(w, http.StatusPreconditionFailed, LiveMemoryReadResponse{
				OK:        false,
				DeviceID:  deviceID,
				Process:   procLabel,
				Backend:   "frida",
				Timestamp: ts,
				Error:     "frida-server unavailable on device " + deviceID + ": " + msg,
			})
			return
		}
		// Strict priority: pid > process_name > package_name.
		// Never resolve package_name when explicit pid or process_name is provided.
		if pid == 0 && req.ProcessName == "" && req.PackageName != "" {
			resolvedPID, _, _ := s.resolveOrLaunchPackagePID(ctx, adbPath, deviceID, req.PackageName, false)
			if resolvedPID > 0 {
				pid = resolvedPID
			}
		}
	}

	pyPath := s.resolveLiveMemoryFridaPython()
	if pyPath == "" {
		writeJSON(w, http.StatusPreconditionFailed, LiveMemoryReadResponse{
			OK:        false,
			DeviceID:  deviceID,
			Process:   procLabel,
			Backend:   "frida",
			Timestamp: ts,
			Error:     "host Python with frida module not detected; set REVLAB_PYTHON or install frida",
		})
		return
	}

	// Enforce strict target priority in the script payload too so lower-priority
	// defaults (e.g. package_name) can never shadow explicit pid or process_name.
	payloadProcName := ""
	payloadPkgName := ""
	if pid == 0 {
		if req.ProcessName != "" {
			payloadProcName = req.ProcessName
		} else {
			payloadPkgName = req.PackageName
		}
	}

	payload := liveMemoryScriptPayload{
		DeviceID:     deviceID,
		Local:        localTarget,
		PID:          pid,
		PackageName:  payloadPkgName,
		ProcessName:  payloadProcName,
		Address:      req.Address,
		Module:       mod,
		Offset:       hexOff,
		IsRelative:   isRel,
		Size:         req.Size,
		DerefOffsets: req.DerefOffsets,
		PtrSize:      req.PtrSize,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "marshal memory read payload: "+err.Error())
		return
	}

	res, runErr := s.runTool(ctx, ToolExecRequest{
		Binary:  pyPath,
		Args:    []string{"-c", liveMemoryReadPythonScript},
		Stdin:   payloadBytes,
		Timeout: liveMemoryReadTimeout,
	})
	if runErr != nil {
		status := http.StatusBadGateway
		if errors.Is(runErr, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		errDetail := fmt.Sprintf("frida memory read failed: %v (%s)", runErr, firstLine(res.Stderr, res.Stdout))
		if isFridaUnavailableError(errDetail) {
			status = http.StatusPreconditionFailed
		}
		writeJSON(w, status, LiveMemoryReadResponse{
			OK:        false,
			DeviceID:  deviceID,
			Process:   procLabel,
			Backend:   "frida",
			Timestamp: ts,
			Error:     errDetail,
		})
		return
	}

	parsed, parseErr := parseLiveMemoryOutput(res.Stdout)
	if parseErr != nil {
		errDetail := fmt.Sprintf("frida memory read exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout, parseErr.Error()))
		status := http.StatusBadGateway
		if isFridaUnavailableError(errDetail) {
			status = http.StatusPreconditionFailed
		}
		writeJSON(w, status, LiveMemoryReadResponse{
			OK:        false,
			DeviceID:  deviceID,
			Process:   procLabel,
			Backend:   "frida",
			Timestamp: ts,
			Error:     errDetail,
		})
		return
	}

	if !parsed.OK || res.ExitCode != 0 {
		errDetail := parsed.Error
		if errDetail == "" {
			errDetail = fmt.Sprintf("frida memory read exited %d: %s", res.ExitCode, firstLine(res.Stderr, res.Stdout))
		}
		status := http.StatusBadGateway
		if isFridaUnavailableError(errDetail) {
			status = http.StatusPreconditionFailed
		}
		writeJSON(w, status, LiveMemoryReadResponse{
			OK:        false,
			DeviceID:  deviceID,
			Process:   procLabel,
			Module:    firstNonEmpty(parsed.Module, mod),
			Offset:    firstNonEmpty(parsed.Offset, hexOff),
			Backend:   "frida",
			Timestamp: ts,
			Warnings:  parsed.Warnings,
			Error:     errDetail,
		})
		return
	}

	hexOut := strings.ToLower(strings.TrimSpace(parsed.Hex))
	asciiOut := parsed.ASCIIPreview
	if asciiOut == "" && hexOut != "" {
		asciiOut = formatASCIIPreview(hexOut)
	}
	readSize := parsed.Size
	if readSize == 0 {
		readSize = len(hexOut) / 2
	}
	if readSize == 0 {
		readSize = req.Size
	}

	resolvedPID := parsed.ResolvedPID
	if resolvedPID == 0 && pid > 0 {
		resolvedPID = pid
	}
	resolvedProc := strings.TrimSpace(parsed.ResolvedProcess)
	displayProc := procLabel
	if resolvedProc != "" {
		displayProc = resolvedProc
	} else if resolvedPID > 0 {
		displayProc = "pid:" + strconv.Itoa(resolvedPID)
	}

	writeJSON(w, http.StatusOK, LiveMemoryReadResponse{
		OK:              true,
		DeviceID:        deviceID,
		Process:         displayProc,
		ResolvedPID:     resolvedPID,
		ResolvedProcess: resolvedProc,
		ResolvedAddress: firstNonEmpty(parsed.ResolvedAddress, req.Address),
		Module:          firstNonEmpty(parsed.Module, mod),
		Offset:          firstNonEmpty(parsed.Offset, hexOff),
		Size:            readSize,
		Hex:             hexOut,
		ASCIIPreview:    asciiOut,
		PointerPreviews: parsed.PointerPreviews,
		Backend:         "frida",
		Timestamp:       ts,
		Warnings:        parsed.Warnings,
	})
}

func parseLiveMemoryOutput(stdout string) (liveMemoryScriptOutput, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return liveMemoryScriptOutput{}, errors.New("empty live memory output")
	}
	var out liveMemoryScriptOutput
	if err := json.Unmarshal([]byte(trimmed), &out); err == nil {
		return out, nil
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			if err := json.Unmarshal([]byte(line), &out); err == nil {
				return out, nil
			}
		}
	}
	return liveMemoryScriptOutput{}, errors.New("live memory output did not contain valid JSON")
}

// liveMemoryReadPythonScript performs strictly read-only live memory inspection
// via Frida (readByteArray, findModuleByName, DebugSymbol.fromAddress).
const liveMemoryReadPythonScript = `
import json, sys
import frida

AGENT_JS = r"""
'use strict';

function bytesToHex(buf) {
  if (!buf) return '';
  var u8 = new Uint8Array(buf);
  var out = [];
  for (var i = 0; i < u8.length; i++) {
    var h = u8[i].toString(16);
    out.push(h.length === 1 ? '0' + h : h);
  }
  return out.join('');
}

function bytesToAscii(buf) {
  if (!buf) return '';
  var u8 = new Uint8Array(buf);
  var out = [];
  for (var i = 0; i < u8.length; i++) {
    var c = u8[i];
    out.push((c >= 0x20 && c <= 0x7e) ? String.fromCharCode(c) : '.');
  }
  return out.join('');
}

function readBytesCompat(addr, size) {
  if (typeof Memory !== 'undefined' && typeof Memory.readByteArray === 'function') {
    return Memory.readByteArray(addr, size);
  }
  return addr.readByteArray(size);
}

function resolveSym(addr) {
  try {
    var sym = DebugSymbol.fromAddress(addr);
    if (!sym) return '';
    if (sym.moduleName && sym.name) {
      return sym.moduleName + '!' + sym.name;
    }
    if (sym.moduleName) {
      var mod = Process.findModuleByName(sym.moduleName);
      if (mod && mod.base) {
        return sym.moduleName + '+0x' + addr.sub(mod.base).toString(16);
      }
      return sym.moduleName;
    }
    return sym.name || '';
  } catch (e) {
    return '';
  }
}

rpc.exports = {
  readMemory: function(cfg) {
    var warnings = [];
    var size = Math.min(Math.max(parseInt(cfg.size, 10) || 64, 1), 4096);
    var ptrSize = (cfg.ptr_size === 4) ? 4 : 8;
    var targetAddr = null;
    var modName = cfg.module || '';
    var offsetStr = cfg.offset || '';

    if (cfg.is_relative && modName) {
      var mod = Process.findModuleByName(modName);
      if (!mod) {
        throw new Error('module not found: ' + modName);
      }
      targetAddr = mod.base.add(ptr(offsetStr));
    } else {
      targetAddr = ptr(offsetStr);
      try {
        var foundMod = Process.findModuleByAddress(targetAddr);
        if (foundMod) {
          modName = foundMod.name || '';
          offsetStr = '0x' + targetAddr.sub(foundMod.base).toString(16);
        }
      } catch (e) {}
    }

    var rawBuf = readBytesCompat(targetAddr, size);
    if (!rawBuf) {
      throw new Error('unable to read ' + size + ' bytes at ' + targetAddr.toString());
    }

    var previews = [];
    var derefs = cfg.deref_offsets || [];
    var maxDerefs = Math.min(derefs.length, 8);
    for (var i = 0; i < maxDerefs; i++) {
      var off = parseInt(derefs[i], 10);
      if (isNaN(off) || off < 0 || off + ptrSize > size) {
        warnings.push('deref offset out of bounds: ' + derefs[i]);
        continue;
      }
      try {
        var fieldPtr = targetAddr.add(off);
        var targetVal = (ptrSize === 4) ? ptr(fieldPtr.readU32()) : ptr(fieldPtr.readU64().toString());
        var symStr = '';
        var previewHex = '';
        if (!targetVal.isNull()) {
          symStr = resolveSym(targetVal);
          try {
            var pBuf = readBytesCompat(targetVal, 32);
            previewHex = bytesToHex(pBuf);
          } catch (pe) {
            warnings.push('deref preview unreadable at offset ' + off + ': ' + targetVal.toString());
          }
        }
        previews.push({
          field_offset: off,
          target_addr: targetVal.toString(),
          symbol: symStr,
          hex_preview: previewHex
        });
      } catch (de) {
        warnings.push('deref failed at offset ' + off + ': ' + de.message);
      }
    }

    var actualPid = 0;
    try { actualPid = parseInt(Process.id, 10) || 0; } catch (e) {}
    var actualProc = '';
    try {
      var mods = Process.enumerateModules();
      if (mods && mods.length > 0 && mods[0] && mods[0].name) {
        actualProc = String(mods[0].name);
      }
    } catch (e) {}

    return {
      ok: true,
      resolved_pid: actualPid,
      resolved_process: actualProc,
      resolved_address: targetAddr.toString(),
      module: modName,
      offset: offsetStr,
      size: new Uint8Array(rawBuf).length,
      hex: bytesToHex(rawBuf),
      ascii_preview: bytesToAscii(rawBuf),
      pointer_previews: previews,
      warnings: warnings
    };
  }
};
"""

def resolve_device(cfg):
    if cfg.get("local"):
        return frida.get_local_device()
    dev_id = cfg["device_id"]
    try:
        return frida.get_device(dev_id, timeout=5)
    except Exception:
        pass
    for d in frida.enumerate_devices():
        if d.id == dev_id:
            return d
    raise RuntimeError(f"frida device {dev_id!r} not found")

def resolve_target(dev, cfg):
    """Strict process resolution priority: pid > process_name > package_name."""
    pid = int(cfg.get("pid") or 0)
    proc_name = (cfg.get("process_name") or "").strip()
    pkg_name = (cfg.get("package_name") or "").strip()
    procs = []
    try:
        procs = list(dev.enumerate_processes())
    except Exception:
        procs = []
    if pid > 0:
        matched_name = ""
        for p in procs:
            if getattr(p, "pid", 0) == pid:
                matched_name = getattr(p, "name", "") or ""
                break
        return pid, pid, matched_name
    if proc_name:
        for p in procs:
            if getattr(p, "name", "") == proc_name:
                return int(p.pid), int(p.pid), p.name
        return proc_name, 0, proc_name
    if pkg_name:
        for p in procs:
            if getattr(p, "name", "") == pkg_name:
                return int(p.pid), int(p.pid), p.name
        return pkg_name, 0, pkg_name
    raise RuntimeError("target process not specified")

def main():
    cfg = json.loads(sys.stdin.read())
    session = None
    script = None
    try:
        dev = resolve_device(cfg)
        target, resolved_pid, resolved_proc = resolve_target(dev, cfg)
        session = dev.attach(target)
        script = session.create_script(AGENT_JS)
        script.load()
        res = script.exports_sync.read_memory(cfg)
        actual_pid = int(res.get("resolved_pid") or 0) or int(getattr(session, "pid", 0) or 0) or resolved_pid
        actual_proc = resolved_proc
        if not actual_proc and actual_pid > 0:
            try:
                for p in dev.enumerate_processes():
                    if getattr(p, "pid", 0) == actual_pid:
                        actual_proc = getattr(p, "name", "") or ""
                        break
            except Exception:
                pass
        if not actual_proc:
            actual_proc = str(res.get("resolved_process") or "")
        if actual_pid > 0:
            res["resolved_pid"] = actual_pid
        if actual_proc:
            res["resolved_process"] = actual_proc
        print(json.dumps(res, ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        sys.exit(1)
    finally:
        if script is not None:
            try:
                script.unload()
            except Exception:
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass

if __name__ == "__main__":
    main()
`

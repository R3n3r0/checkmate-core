//! Plugin checkmate in WebAssembly (guest di riferimento).
//!
//! Implementa l'ABI piatta host<->guest che il WasmRunner si aspetta
//! (vedi docs/plugin-dev/10-wasm.md). I payload sono JSON: lo stesso
//! plugincontract.Input in ingresso, plugincontract.Output in uscita.
//!
//! La logica qui e' uno scheletro: segnala le risposte il cui corpo contiene
//! "secret-marker". Sostituisci `logica` con il tuo detector; manifest, ABI e
//! allocatore restano identici.

use serde_json::{json, Value};

/// Manifest del plugin (api_version DEVE valere 1). `effects` DEVE valere
/// ["none"]: il runtime wasm gira senza WASI e l'host rifiuta al caricamento
/// qualunque plugin che dichiari effetti esterni (o che non li dichiari).
const MANIFEST: &str = r#"{
  "name": "wasm-esempio",
  "version": "0.1.0",
  "api_version": 1,
  "category": "webappscan",
  "description": "Plugin WebAssembly di riferimento: segnala le risposte il cui corpo contiene 'secret-marker'. Scheletro da estendere.",
  "effects": ["none"],
  "inputs": [{"name": "responses", "type": "httpresponse", "required": true, "description": "Risposte HTTP da analizzare"}],
  "outputs": [{"name": "findings", "type": "findings", "description": "Finding prodotti"}],
  "ui": {"type": "table", "columns": ["asset", "severity", "title"]}
}"#;

// --- ABI di memoria ---------------------------------------------------------

/// Alloca `len` byte e ritorna il puntatore: l'host vi scrive l'input.
#[no_mangle]
pub extern "C" fn alloc(len: u32) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len as usize);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf); // l'istanza e' effimera: l'host la scarta a fine run
    ptr
}

/// Libera cio' che `restituisci` ha prodotto; l'host lo chiama dopo aver letto.
///
/// # Safety
/// `ptr`/`len` devono essere quelli ritornati da una `restituisci` precedente.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: u32) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(ptr, len as usize);
    drop(Box::from_raw(slice as *mut [u8]));
}

/// Impacchetta puntatore e lunghezza in un u64 (ptr nei 32 bit alti).
fn restituisci(dati: Vec<u8>) -> u64 {
    let slice = dati.into_boxed_slice(); // capacita' == lunghezza
    let len = slice.len() as u64;
    let ptr = Box::into_raw(slice) as *mut u8 as u64;
    (ptr << 32) | len
}

// --- Entrypoint del contratto ----------------------------------------------

/// Ritorna il manifest JSON (impacchettato ptr<<32|len).
#[no_mangle]
pub extern "C" fn manifest() -> u64 {
    restituisci(MANIFEST.as_bytes().to_vec())
}

/// Esegue il plugin: JSON Input in [ptr,len), JSON Output impacchettato.
///
/// # Safety
/// `ptr`/`len` devono riferirsi a byte validi scritti dall'host via `alloc`.
#[no_mangle]
pub unsafe extern "C" fn execute(ptr: *const u8, len: u32) -> u64 {
    let input = std::slice::from_raw_parts(ptr, len as usize).to_vec();
    restituisci(logica(&input))
}

// --- Logica del plugin (da sostituire) --------------------------------------

fn logica(input: &[u8]) -> Vec<u8> {
    let v: Value = match serde_json::from_slice(input) {
        Ok(v) => v,
        Err(_) => return b"{}".to_vec(),
    };
    let mut findings: Vec<Value> = Vec::new();
    let risposte = v
        .get("data")
        .and_then(|d| d.get("responses"))
        .and_then(|r| r.as_array());
    if let Some(risposte) = risposte {
        for r in risposte {
            let corpo = r.get("body").and_then(Value::as_str).unwrap_or("");
            let url = r.get("url").and_then(Value::as_str).unwrap_or("");
            if corpo.to_lowercase().contains("secret-marker") {
                findings.push(json!({
                    "asset": url,
                    "kind": "custom",
                    "key": "wasm-marker",
                    "severity": "high",
                    "title": "Marcatore segreto trovato"
                }));
            }
        }
    }
    serde_json::to_vec(&json!({"data": {"findings": findings}})).unwrap_or_else(|_| b"{}".to_vec())
}

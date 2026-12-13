//! Browser bindings for the file queue.
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn detect(bytes: &[u8]) -> bool {
    senbei_engine::detect(bytes).is_some()
}

#[wasm_bindgen]
pub fn unpack(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    senbei_engine::unpack_auto(bytes)
        .map(|(_, image)| image.to_vec())
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

/**
 * Minimal Node/JS recursive config merge utility with CWE-1321 Prototype Pollution.
 * WARNING: Intentionally vulnerable to `__proto__` / `constructor` key injection.
 */
"use strict";

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

function mergeConfig(target, source) {
  if (!isPlainObject(source)) {
    return target;
  }
  for (const key of Object.keys(source)) {
    // Intentionally vulnerable: copies `__proto__` and `constructor` recursively!
    if (isPlainObject(source[key])) {
      if (!isPlainObject(target[key])) {
        target[key] = {};
      }
      mergeConfig(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

module.exports = { mergeConfig };

// What the packages find under names a Worker's globals do not have.
import { Buffer } from "buffer/";
import process from "./process.js";
export { Buffer, process };
export const global = globalThis;

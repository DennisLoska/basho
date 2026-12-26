import "./styles.css";
import { initTheme } from "@pelen/kit/themes";
import { render } from "solid-js/web";
import { App } from "./App";

initTheme({
  storageKey: "pelen-theme",
  legacyKeys: ["basho-theme"],
  defaultPreference: "matte-black",
});

const root = document.getElementById("root");
if (root) {
  render(() => <App />, root);
}

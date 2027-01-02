export const CHAT_PREFERENCES_STORAGE_KEY = "basho-chat-preferences";
const LEGACY_CHAT_SETTINGS_STORAGE_KEY = "basho-chat-settings";

/**
 * Moves the choices stored by earlier versions to the current key. Those versions saved the whole
 * state, so `vadEnabled: false` was stored without ever being chosen and is not carried over.
 */
export function migrateChatPreferences(storage: Pick<Storage, "getItem" | "setItem" | "removeItem">): void {
  try {
    const raw = storage.getItem(LEGACY_CHAT_SETTINGS_STORAGE_KEY);
    if (raw === null) return;
    if (storage.getItem(CHAT_PREFERENCES_STORAGE_KEY) === null) {
      const legacy: unknown = JSON.parse(raw);
      if (typeof legacy === "object" && legacy !== null && !Array.isArray(legacy)) {
        const choices = Object.fromEntries(
          Object.entries(legacy).filter(([key, value]) => key !== "vadEnabled" || value !== false),
        );
        storage.setItem(CHAT_PREFERENCES_STORAGE_KEY, JSON.stringify(choices));
      }
    }
    storage.removeItem(LEGACY_CHAT_SETTINGS_STORAGE_KEY);
  } catch {
    // Unreadable or unavailable storage keeps the defaults.
  }
}

import { ref } from 'vue';

export type ThemePreference = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'solen.theme';
const ALLOWED_PREFERENCES: readonly ThemePreference[] = ['light', 'dark', 'system'];

function readStoredPreference(): ThemePreference {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw && (ALLOWED_PREFERENCES as readonly string[]).includes(raw)) {
      return raw as ThemePreference;
    }
  } catch {
    // Storage access may be restricted; fall back cleanly.
  }
  return 'system';
}

function detectSystemTheme(): ResolvedTheme {
  try {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function resolve(pref: ThemePreference): ResolvedTheme {
  return pref === 'system' ? detectSystemTheme() : pref;
}

const preference = ref<ThemePreference>(readStoredPreference());
const resolvedTheme = ref<ResolvedTheme>(resolve(preference.value));

function applyToDom(pref: ThemePreference, resolved: ResolvedTheme): void {
  if (typeof document === 'undefined') {
    return;
  }
  document.documentElement.dataset.theme = resolved;
  document.documentElement.dataset.themePreference = pref;
}

applyToDom(preference.value, resolvedTheme.value);

if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
  const mql = window.matchMedia('(prefers-color-scheme: dark)');
  const onChange = () => {
    if (preference.value === 'system') {
      resolvedTheme.value = detectSystemTheme();
      applyToDom(preference.value, resolvedTheme.value);
    }
  };
  if (typeof mql.addEventListener === 'function') {
    mql.addEventListener('change', onChange);
  }
}

export function setThemePreference(next: ThemePreference): void {
  if (!(ALLOWED_PREFERENCES as readonly string[]).includes(next)) {
    return;
  }
  preference.value = next;
  resolvedTheme.value = resolve(next);
  applyToDom(next, resolvedTheme.value);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {
    // Ignore storage quota / privacy mode write errors.
  }
}

export function toggleLightDark(): void {
  setThemePreference(resolvedTheme.value === 'dark' ? 'light' : 'dark');
}

export function useTheme() {
  return {
    preference,
    resolvedTheme,
    setThemePreference,
    toggleLightDark,
  };
}

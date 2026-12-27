import { currentOfficer } from "../services/api";

const OFFICER_KEY = "aegispatrol.officerId";

/** The signed-in officer, or the ID last typed on this computer when sign-in is off. */
export function readOfficer(): string {
  const signedIn = currentOfficer();
  if (signedIn) return signedIn;
  try {
    return localStorage.getItem(OFFICER_KEY) ?? "";
  } catch {
    return "";
  }
}

export function rememberOfficer(id: string) {
  if (currentOfficer()) return;
  try {
    localStorage.setItem(OFFICER_KEY, id.trim());
  } catch {
    /* storage unavailable: the ID is just not remembered */
  }
}

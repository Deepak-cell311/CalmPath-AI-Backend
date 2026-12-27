import type { Express, Request, Response } from "express";
import { isAuthenticatedToken } from "./auth/middleware";
import { patientFilter, type PatientFilter } from "./auth/patient-access";
import type { IStorage } from "./storage";
import type { Reminder } from "../shared/schema";

type Store = Pick<IStorage, "getUser" | "deleteTherapeuticPhoto" | "deleteMedication" |
  "updateReminder" | "deleteReminder" | "markReminderAsCompleted" |
  "getScopedUnreadAlerts" | "markAlertAsRead" | "getPatientStatusCounts" | "getScopedFacilityMembers">;

function resourceId(value: string): number | undefined {
  const id = Number(value);
  return /^[1-9]\d*$/.test(value) && Number.isSafeInteger(id) && id <= 2147483647 ? id : undefined;
}

// Request input can never choose an account/facility scope.
export function registerPatientResourceRoutes(app: Express, store: Store) {
  const scoped = (handler: (req: Request, res: Response, filter: PatientFilter) => Promise<unknown>) =>
    async (req: Request, res: Response) => {
      try {
        const account = await store.getUser(req.user.userId);
        const filter = account && patientFilter(account);
        if (!filter) return res.status(403).json({ message: "Patient access denied" });
        await handler(req, res, filter);
      } catch {
        // Do not return patient data, failed SQL or driver internals in an error.
        res.status(500).json({ message: "Patient resource operation failed" });
      }
    };
  const mutation = (action: (id: number, filter: PatientFilter) => Promise<boolean>, message: string, empty = false) =>
    scoped(async (req, res, filter) => {
      const id = resourceId(String(req.params.id));
      if (!id) return res.status(400).json({ message: "Invalid resource ID" });
      if (!await action(id, filter)) return res.status(404).json({ message: "Resource not found" });
      return empty ? res.status(204).send() : res.json({ message });
    });

  app.delete("/api/photos/:id", isAuthenticatedToken, mutation(
    (id, filter) => store.deleteTherapeuticPhoto(id, filter), "Photo deleted successfully"));
  app.delete("/api/medications/:id", isAuthenticatedToken, mutation(
    (id, filter) => store.deleteMedication(id, filter), "Medication deleted successfully"));
  app.delete("/api/reminders/:id", isAuthenticatedToken, mutation(
    (id, filter) => store.deleteReminder(id, filter), "Reminder deleted successfully", true));
  app.post("/api/reminders/:id/complete", isAuthenticatedToken, mutation(
    (id, filter) => store.markReminderAsCompleted(id, filter), "Reminder marked as completed"));
  app.patch("/api/alerts/:id/read", isAuthenticatedToken, mutation(
    (id, filter) => store.markAlertAsRead(id, filter), "Alert marked as read"));

  app.put("/api/reminders/:id", isAuthenticatedToken, scoped(async (req, res, filter) => {
    const id = resourceId(String(req.params.id));
    if (!id) return res.status(400).json({ message: "Invalid resource ID" });
    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
      return res.status(400).json({ message: "Invalid reminder data" });
    }
    const { message, scheduledTime, isActive } = req.body;
    const update: Partial<Reminder> = {};
    if (message !== undefined) {
      if (typeof message !== "string" || !message.trim() || message.length > 2000) return res.status(400).json({ message: "Invalid reminder message" });
      update.message = message;
    }
    if (scheduledTime !== undefined) {
      if (typeof scheduledTime !== "string") return res.status(400).json({ message: "Invalid scheduled time" });
      const scheduledDate = new Date(scheduledTime);
      if (!Number.isFinite(scheduledDate.valueOf()) || scheduledDate <= new Date()) return res.status(400).json({ message: "Scheduled time must be in the future" });
      update.scheduledTime = scheduledDate;
    }
    if (isActive !== undefined) {
      if (typeof isActive !== "boolean") return res.status(400).json({ message: "Invalid active status" });
      update.isActive = isActive;
    }
    if (!Object.keys(update).length) return res.status(400).json({ message: "No supported update fields" });
    update.updatedAt = new Date();
    const reminder = await store.updateReminder(id, update, filter);
    if (!reminder) return res.status(404).json({ message: "Resource not found" });
    return res.json(reminder);
  }));

  app.get("/api/facility/members", isAuthenticatedToken, scoped(async (req, res, filter) => {
    if (!("facilityId" in filter)) return res.status(403).json({ message: "Facility access denied" });
    // Legacy same-facility query remains compatible, but cannot select a tenant.
    if (req.query.facilityId !== undefined && req.query.facilityId !== filter.facilityId) {
      return res.status(403).json({ message: "Facility access denied" });
    }
    return res.json(await store.getScopedFacilityMembers(filter));
  }));

  app.get("/api/alerts", isAuthenticatedToken, scoped(async (_req, res, filter) =>
    res.json(await store.getScopedUnreadAlerts(filter))));
  app.get("/api/analytics/status-counts", isAuthenticatedToken, scoped(async (_req, res, filter) =>
    res.json(await store.getPatientStatusCounts(filter))));
}

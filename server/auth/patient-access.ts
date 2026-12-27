import type { Request, Response, NextFunction } from "express";

type Account = { id: string; accountType: string | null; facilityId: string | null; facilityStaffFacilityId: string | null; isActive: boolean | null };
type Patient = { userId: string | null; facilityId: string | null };
type Store = { getUser(id: string): Promise<Account | undefined>; getPatient(id: number): Promise<Patient | undefined> };

export type PatientFilter = { userId: string } | { facilityId: string };

export function patientFilter(user: Account): PatientFilter | undefined {
    if (user.isActive === false) return;
    if (user.accountType === "Facility Staff") {
        const facilityId = user.facilityStaffFacilityId || user.facilityId;
        return facilityId ? { facilityId } : undefined;
    }
    if (user.accountType === "Patient" || user.accountType === "Family Member") return { userId: user.id };
}
export function patientScope(store: Store) {
    return async (req: Request, res: Response, next: NextFunction) => {
        try {
            const user = await store.getUser(req.user.userId);
            const filter = user && patientFilter(user);
            if (!filter) return res.status(403).json({ message: "Patient access denied" });
            const id = Number(req.params.id);
            if (!/^[1-9]\d*$/.test(String(req.params.id)) || !Number.isSafeInteger(id) || id > 2147483647) return res.status(400).json({ message: "Invalid patient ID" });
            const patient = await store.getPatient(id);
            if (!patient || ("userId" in filter ? patient.userId !== filter.userId : patient.facilityId !== filter.facilityId)) {
                return res.status(404).json({ message: "Patient not found" });
            }
            next();
        } catch (error) { next(error); }
    };
}
export function blockUnsafeDebug(req: Request, res: Response, next: NextFunction) {
    const path = req.path.toLowerCase().replace(/\/+$/, "");
    if (/^\/(api\/)?debug(?:\/|$)/.test(path) ||
        /^\/api\/(?:test-uploads|test-static)(?:\/|$)/.test(path) ||
        ["/api/auth/create-test-user", "/api/billing/test-subscription-webhook", "/api/billing/test-webhook-secret", "/api/billing/manual-activate", "/api/billing/quick-fix", "/api/facility/test-webhook"].includes(path)) {
        return res.status(404).json({ message: "Not found" });
    }
    next();
}

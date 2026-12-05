export const POINTS_PER_SUBMISSION = 25;

export const REJECTION_REASON_MAX = 300;

// Older entries without a recorded approval also need admin review. Rejected entries earn nothing.
export const submissionTotals = {
  $group: {
    _id: null,
    points: { $sum: { $cond: [{ $eq: ["$status", "approved"] }, "$pointsAwarded", 0] } },
    pendingPoints: { $sum: { $cond: [{ $in: ["$status", ["approved", "rejected"]] }, 0, POINTS_PER_SUBMISSION] } },
    submissionCount: { $sum: 1 },
  },
};

export function publicSubmission(submission) {
  const approved = submission.status === "approved";
  const rejected = submission.status === "rejected";
  return {
    id: String(submission._id),
    email: submission.email,
    recoveryEmail: submission.recoveryEmail,
    status: approved ? "approved" : rejected ? "rejected" : "pending",
    pointsAwarded: approved ? submission.pointsAwarded || 0 : 0,
    pendingPoints: approved || rejected || !submission.userId ? 0 : POINTS_PER_SUBMISSION,
    approvedAt: submission.approvedAt || null,
    rejectionReason: rejected ? submission.rejectionReason || "" : "",
    rejectedAt: rejected ? submission.rejectedAt || null : null,
    createdAt: submission.createdAt,
  };
}

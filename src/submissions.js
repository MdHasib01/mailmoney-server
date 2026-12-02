export const POINTS_PER_SUBMISSION = 25;

// Older entries without a recorded approval also need admin review.
export const submissionTotals = {
  $group: {
    _id: null,
    points: { $sum: { $cond: [{ $eq: ["$status", "approved"] }, "$pointsAwarded", 0] } },
    pendingPoints: { $sum: { $cond: [{ $eq: ["$status", "approved"] }, 0, POINTS_PER_SUBMISSION] } },
    submissionCount: { $sum: 1 },
  },
};

export function publicSubmission(submission) {
  const approved = submission.status === "approved";
  return {
    id: String(submission._id),
    email: submission.email,
    recoveryEmail: submission.recoveryEmail,
    status: approved ? "approved" : "pending",
    pointsAwarded: approved ? submission.pointsAwarded || 0 : 0,
    pendingPoints: approved || !submission.userId ? 0 : POINTS_PER_SUBMISSION,
    approvedAt: submission.approvedAt || null,
    createdAt: submission.createdAt,
  };
}

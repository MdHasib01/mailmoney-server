export const POINTS_PER_SUBMISSION = 20;
// Paid to whoever referred the submitter, for each of the submitter's approved entries.
export const REFERRAL_POINTS = 5;

export const REJECTION_REASON_MAX = 300;

const isPending = { $not: [{ $in: ["$status", ["approved", "rejected"]] }] };

// Older entries without a recorded approval also need admin review. Rejected entries earn nothing.
export const submissionTotals = {
  $group: {
    _id: null,
    points: { $sum: { $cond: [{ $eq: ["$status", "approved"] }, "$pointsAwarded", 0] } },
    pendingPoints: { $sum: { $cond: [isPending, POINTS_PER_SUBMISSION, 0] } },
    submissionCount: { $sum: 1 },
  },
};

// Totals over the submissions a user referred (match on referrerId before this stage).
export const referralTotals = {
  $group: {
    _id: null,
    points: { $sum: { $cond: [{ $eq: ["$status", "approved"] }, { $ifNull: ["$referralPoints", 0] }, 0] } },
    pendingPoints: { $sum: { $cond: [isPending, REFERRAL_POINTS, 0] } },
    approvedCount: { $sum: { $cond: [{ $eq: ["$status", "approved"] }, 1, 0] } },
    pendingCount: { $sum: { $cond: [isPending, 1, 0] } },
    rejectedCount: { $sum: { $cond: [{ $eq: ["$status", "rejected"] }, 1, 0] } },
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

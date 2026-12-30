// Choices of the report of an IP address and of the abuse report – without the database, the browser part needs them too.

/** periods (?p=…); 'all' = as long as the log is kept */
export const REPORT_PERIODS = ['day', 'week', 'month', 'all'] as const;
export type ReportPeriod = (typeof REPORT_PERIODS)[number];
/** log lines in the text of the abuse report */
export const ABUSE_LINES = [50, 100, 500] as const;
export type AbuseLines = (typeof ABUSE_LINES)[number];

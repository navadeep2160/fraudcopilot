# Human annotation protocol

Use the two CSV sheets in a local spreadsheet. Give each reviewer their own copy and independent access to the underlying authorised evidence. Remove personal and payment identifiers from messages before importing them. Record the population as field or fixture. Keep English, Hindi, Telugu and Hinglish distinct. Record the campaign or source group, observation timestamp with timezone and provenance.

1. Have two people independently select `fraud_lure`, `legitimate` or `uncertain`. Preserve each original rating and date. A disagreement requires review by a third person for training admission. Keep unresolved cases in the audit.
2. Assign campaign-disjoint chronological splits before model fitting. Retain uncertainty and report the reviewed count, class distribution, raw agreement and Cohen’s kappa by reviewer pair. An undefined kappa stays undefined.
3. For recovery, enter one primary-source section and its date per row, and record who checked the wording and when. Pending or stale entries require review. Leave any proposed legal outcome unfilled until verified.
4. Run `python -m fraudcopilot.shield.human_review messages message_review.csv` or `python -m fraudcopilot.shield.human_review recovery recovery_review.csv` with `PYTHONPATH=src`. Use `--training-csv` only for export to a new training file.

The sheets contain column headings only. No person’s judgment or agreement statistic is supplied.

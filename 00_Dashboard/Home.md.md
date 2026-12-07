# Home

## Open tasks
```tasks
not done
path does not include 99_Templates
sort by due
limit 20
```

## New emails to process
```dataview
TABLE from, subject, category
FROM "05_Inbox/Emails"
WHERE status = "new"
SORT file.ctime DESC
LIMIT 15
```

## Job tracker
```dataview
TABLE company, role, match_score, status
FROM "04_Career/Job Leads"
WHERE status = "to-apply"
SORT match_score DESC
LIMIT 10
```

## Recent notes
```dataview
TABLE type, status
FROM "02_Notes"
SORT file.ctime DESC
LIMIT 10
```
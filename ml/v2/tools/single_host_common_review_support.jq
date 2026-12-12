# Operator-side support counts after the locked review passes the existing evaluator.
. as $ranking
| $review[0] as $locked
| if $locked.blind_review != true or $locked.evaluation_sha256 != $ranking.evaluation_sha256
    or ($locked.labels | keys) != ($ranking.alerts | keys)
  then error("Locked review and ranking cohort differ")
  else $ranking.scores
  end
| to_entries
| map(select(.key | startswith("local-")))
| map(
    . as $candidate
    | {
        key: $candidate.key,
        value: (
          ["severity", "heuristic"]
          | map(
              . as $baseline
              | [
                  ($candidate.value | keys[]) as $id
                  | select($ranking.scores[$baseline] | has($id))
                  | $locked.labels[$id].grade
                ] as $grades
              | {
                  key: $baseline,
                  value: {
                    total: ($grades | length),
                    relevant: ([$grades[] | select(. > 0)] | length),
                    nonrelevant: ([$grades[] | select(. == 0)] | length)
                  }
                }
            )
          | from_entries
        )
      }
  )
| from_entries

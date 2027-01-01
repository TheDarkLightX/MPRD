//! Pure reference over the original proposals. No allocation or arithmetic on scores.
//! The verification harness adds contracts and loop invariants to these function bodies.

pub struct Offer {
    pub approved: bool,
    pub risk: u64,
    pub cost: u64,
    pub score: i64,
}

pub fn eligible(row: &Offer, risk: u64, cost: u64) -> bool {
    row.approved && row.risk <= risk && row.cost <= cost
}

pub fn winner(rows: &[Offer], risk: u64, cost: u64) -> Option<usize> {
    let mut best: Option<usize> = None;
    let mut i: usize = 0;
    while i < rows.len() {
        if eligible(&rows[i], risk, cost) {
            let better = match best {
                None => true,
                Some(j) => rows[i].score > rows[j].score,
            };
            if better {
                best = Some(i);
            }
        }
        i += 1;
    }
    best
}

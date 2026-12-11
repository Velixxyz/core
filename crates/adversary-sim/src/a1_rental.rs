//! Adversary A1: Hashrate-Matched Rented Compute vs. Dedicated-ASIC 51% Attack Cost Model.
//!
//! Models an attacker matching the **honest network's hashrate** (`GH/s`), NOT its wattage,
//! separating:
//! 1. **Cold-start matrix** (honest fleet = GPU/FPGA, before dedicated ASICs exist)
//! 2. **Mature matrix** (honest fleet = dedicated 7nm Keccak ASICs)
//! 3. **Algorithm-sharing scenario** (borrowing hashrate from a larger chain sharing single `SHA3-256`
//!    vs. a unique two-family hash `SHA3-256(BLAKE3)` with zero external ASIC overhang)
//!
//! All hardware figures below are explicitly tagged `[estimate]` parameters pending sourced quotes.

/// Hardware class parameters for SHA3-256 / Keccak-f[1600] PoW mining (`[estimate]`).
#[derive(Debug, Clone, Copy)]
pub struct HardwareProfile {
    pub name: &'static str,
    /// Sustained SHA3-256 hashrate per unit in GH/s (`[estimate]`).
    pub gh_per_sec: f64,
    /// Wall power draw per unit in Watts (`[estimate]`).
    pub watts: f64,
    /// Cloud / marketplace spot rental price in USD/hour (`None` if non-rentable dedicated ASIC).
    pub spot_rental_usd_per_hr: Option<f64>,
    /// Upper bound on globally rentable spot units (`None` if purchased/owned hardware).
    pub max_rentable_units: Option<f64>,
    /// Purchase price per unit in USD (`[estimate]`).
    pub unit_capex_usd: f64,
    /// True if single-purpose hardware (CAPEX becomes stranded if attack destroys coin value).
    pub sunk_capex: bool,
}

/// Whether the required attacker fleet fits within realistic spot-market liquidity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpotFeasibility {
    Feasible,
    ExceedsSpotLiquidity,
}

/// Hashrate-matched 51% attack cost output row.
#[derive(Debug, Clone)]
pub struct AttackCostRow {
    pub regime: &'static str,
    pub network_mw: f64,
    pub honest_profile: &'static str,
    pub honest_ph_per_sec: f64,
    pub attacker_profile: &'static str,
    pub attacker_units: f64,
    pub feasibility: SpotFeasibility,
    pub six_block_opex_usd: f64,
    pub one_hour_opex_usd: f64,
    pub day_opex_usd: f64,
    pub sunk_capex_usd: f64,
    pub total_1h_at_risk_usd: f64,
}

/// Algorithm-sharing attack scenario (borrowing hashrate from a larger chain sharing the same PoW).
#[derive(Debug, Clone)]
pub struct AlgoSharingRow {
    pub pow_choice: &'static str,
    pub target_network_mw: f64,
    pub external_same_algo_mw: f64,
    pub external_share_needed_pct: f64,
    pub six_block_bribe_opex_usd: f64,
    pub feasible_from_external_chain: bool,
}

/// Reference 2026 hardware profiles (`[estimate]` — unverified parameter inputs for modeling).
pub fn reference_profiles() -> [HardwareProfile; 4] {
    [
        HardwareProfile {
            name: "Consumer GPU (RTX 4090 spot) [est]",
            gh_per_sec: 2.5,
            watts: 350.0,
            spot_rental_usd_per_hr: Some(0.40),
            max_rentable_units: Some(150_000.0),
            unit_capex_usd: 1_800.0,
            sunk_capex: false,
        },
        HardwareProfile {
            name: "AI Datacenter GPU (H100/B200 spot) [est]",
            gh_per_sec: 4.5,
            watts: 700.0,
            spot_rental_usd_per_hr: Some(2.00),
            max_rentable_units: Some(100_000.0),
            unit_capex_usd: 30_000.0,
            sunk_capex: false,
        },
        HardwareProfile {
            name: "FPGA (VU13P-class spot) [est]",
            gh_per_sec: 18.0,
            watts: 225.0,
            spot_rental_usd_per_hr: Some(1.50),
            max_rentable_units: Some(25_000.0),
            unit_capex_usd: 5_000.0,
            sunk_capex: false,
        },
        HardwareProfile {
            name: "Dedicated 7nm Keccak ASIC [est]",
            gh_per_sec: 150.0,
            watts: 300.0,
            spot_rental_usd_per_hr: None,
            max_rentable_units: None,
            unit_capex_usd: 1_200.0,
            sunk_capex: true,
        },
    ]
}

/// Evaluates a hashrate-matched 51% attack where `honest` consumes `network_mw` and
/// `attacker` matches 100% of `honest`'s total `GH/s`.
pub fn evaluate_attack_cost(
    regime: &'static str,
    network_mw: f64,
    honest: HardwareProfile,
    attacker: HardwareProfile,
    block_time_secs: f64,
    industrial_usd_per_kwh: f64,
) -> AttackCostRow {
    let honest_units = (network_mw * 1_000_000.0) / honest.watts;
    let honest_gh_per_sec = honest_units * honest.gh_per_sec;
    let attacker_units = honest_gh_per_sec / attacker.gh_per_sec;

    let feasibility = match attacker.max_rentable_units {
        Some(cap) if attacker_units > cap => SpotFeasibility::ExceedsSpotLiquidity,
        _ => SpotFeasibility::Feasible,
    };

    let hourly_opex_per_unit = match attacker.spot_rental_usd_per_hr {
        Some(rental) => rental,
        None => (attacker.watts / 1_000.0) * industrial_usd_per_kwh,
    };

    let one_hour_opex_usd = attacker_units * hourly_opex_per_unit;
    let six_block_hours = (6.0 * block_time_secs) / 3_600.0;
    let six_block_opex_usd = one_hour_opex_usd * six_block_hours;
    let day_opex_usd = one_hour_opex_usd * 24.0;
    let sunk_capex_usd = if attacker.sunk_capex {
        attacker_units * attacker.unit_capex_usd
    } else {
        0.0
    };
    let total_1h_at_risk_usd = sunk_capex_usd + one_hour_opex_usd;

    AttackCostRow {
        regime,
        network_mw,
        honest_profile: honest.name,
        honest_ph_per_sec: honest_gh_per_sec / 1_000_000.0,
        attacker_profile: attacker.name,
        attacker_units,
        feasibility,
        six_block_opex_usd,
        one_hour_opex_usd,
        day_opex_usd,
        sunk_capex_usd,
        total_1h_at_risk_usd,
    }
}

/// Runs both Cold-Start (honest = GPU) and Mature (honest = ASIC) matrices across 1, 10, 100 MW.
pub fn run_a1_matrices(block_time_secs: f64, industrial_usd_per_kwh: f64) -> Vec<AttackCostRow> {
    let profiles = reference_profiles();
    let gpu = profiles[0];
    let asic = profiles[3];
    let mut rows = Vec::new();

    for mw in [1.0, 10.0, 100.0] {
        // Cold-start assumes dedicated ASICs do not exist yet (GPU/FPGA attackers only).
        for attacker in &profiles[0..3] {
            rows.push(evaluate_attack_cost(
                "Cold-Start (Honest=GPU)",
                mw,
                gpu,
                *attacker,
                block_time_secs,
                industrial_usd_per_kwh,
            ));
        }
    }
    for mw in [1.0, 10.0, 100.0] {
        for attacker in profiles {
            rows.push(evaluate_attack_cost(
                "Mature (Honest=ASIC)",
                mw,
                asic,
                attacker,
                block_time_secs,
                industrial_usd_per_kwh,
            ));
        }
    }
    rows
}

/// Models borrowing hashrate from a larger chain sharing the same PoW (RFC-002 question).
/// Assumes equal hardware efficiency between peer and target chains; `0 MW peer` is a launch-time assumption.
pub fn run_algorithm_sharing_scenarios(
    block_time_secs: f64,
    industrial_usd_per_kwh: f64,
) -> Vec<AlgoSharingRow> {
    let six_block_hours = (6.0 * block_time_secs) / 3_600.0;
    let cases = [
        ("Single SHA3-256 (if 500 MW equal-eff. peer exists)", 10.0, 500.0),
        ("Single SHA3-256 (if 100 MW equal-eff. peer exists)", 10.0, 100.0),
        ("Two-family SHA3-256(BLAKE3) (0 MW peer at launch)", 10.0, 0.0),
    ];
    cases
        .into_iter()
        .map(|(pow_choice, target_mw, ext_mw)| {
            // Strictly greater external capacity required to out-hash the honest chain (>50%).
            let feasible = ext_mw > target_mw;
            let share_pct = if ext_mw > 0.0 {
                (target_mw / ext_mw) * 100.0
            } else {
                f64::INFINITY
            };
            // Hashprice proxy: 2x industrial electricity (~$0.10/kWh) to compensate peer miners' foregone rewards.
            let bribe_opex = if feasible {
                (target_mw * 1_000.0) * (industrial_usd_per_kwh * 2.0) * six_block_hours
            } else {
                f64::INFINITY
            };
            AlgoSharingRow {
                pow_choice,
                target_network_mw: target_mw,
                external_same_algo_mw: ext_mw,
                external_share_needed_pct: share_pct,
                six_block_bribe_opex_usd: bribe_opex,
                feasible_from_external_chain: feasible,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_consistency_and_monotonicity_invariants() {
        let profiles = reference_profiles();

        // Invariant 1: When attacker == honest, required units == network_watts / watts.
        for p in profiles {
            let r = evaluate_attack_cost("Same", 10.0, p, p, 120.0, 0.05);
            let expected_units = (10.0 * 1_000_000.0) / p.watts;
            assert!((r.attacker_units - expected_units).abs() < 1e-6);
        }

        // Invariant 2: Hashrate conservation — attacker_units * attacker.gh_per_sec == honest_gh_per_sec.
        let asic = profiles[3];
        let gpu = profiles[0];
        let r = evaluate_attack_cost("Mature", 10.0, asic, gpu, 120.0, 0.05);
        assert!((r.attacker_units * gpu.gh_per_sec - r.honest_ph_per_sec * 1_000_000.0).abs() < 1e-3);
        // Matching 10 MW of ASICs with RTX 4090s exceeds spot liquidity.
        assert_eq!(r.feasibility, SpotFeasibility::ExceedsSpotLiquidity);

        // Invariant 3: Linear scaling in network_mw.
        let r1 = evaluate_attack_cost("Cold", 1.0, gpu, gpu, 120.0, 0.05);
        let r10 = evaluate_attack_cost("Cold", 10.0, gpu, gpu, 120.0, 0.05);
        assert!((r10.one_hour_opex_usd - 10.0 * r1.one_hour_opex_usd).abs() < 1e-6);
        assert!((r10.attacker_units - 10.0 * r1.attacker_units).abs() < 1e-6);

        // Invariant 4: Rentable profiles have zero sunk CAPEX; single-purpose ASIC has positive sunk CAPEX.
        assert_eq!(r1.sunk_capex_usd, 0.0);
        let r_asic = evaluate_attack_cost("Mature", 10.0, asic, asic, 120.0, 0.05);
        assert!(r_asic.sunk_capex_usd > 0.0);

        // Invariant 5: Unique two-family PoW has zero external same-algo chain overhang.
        let algos = run_algorithm_sharing_scenarios(120.0, 0.05);
        assert!(!algos.last().unwrap().feasible_from_external_chain);
    }
}

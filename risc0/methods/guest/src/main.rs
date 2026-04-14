// RISC Zero Guest Program: Double Auction Algorithm
//
// This program runs inside the RISC Zero zkVM and computes the double auction
// clearing price and participant allocations. The computation is proven via
// STARK, ensuring the auction was executed correctly.

use risc0_zkvm::guest::env;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Participant {
    pub id: u32,
    pub role: u32,      // 0 = BUY, 1 = SELL
    pub price: u64,     // bid for buyers, ask for sellers
    pub quantity: u64,  // desired trade amount
    pub in_coin: u64,   // initial coin balance
    pub in_energy: u64, // initial energy balance
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuctionInput {
    pub participants: Vec<Participant>,
}

// Public journal output - committed to the zkVM journal
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicJournal {
    pub in_coin: Vec<u64>,      // Initial balances (inputs)
    pub in_energy: Vec<u64>,    // Initial balances (inputs)
    pub out_coin: Vec<u64>,     // Final balances (COMPUTED OUTPUTS)
    pub out_energy: Vec<u64>,   // Final balances (COMPUTED OUTPUTS)
}

fn main() {
    // Read auction input from host
    let auction_input: AuctionInput = env::read();

    // Run double auction algorithm
    let journal = run_double_auction(&auction_input);

    // Commit result to journal (becomes part of the receipt)
    env::commit(&journal);
}

fn run_double_auction(input: &AuctionInput) -> PublicJournal {
    let participants = &input.participants;

    // Separate buyers and sellers
    let mut buyers: Vec<&Participant> = participants
        .iter()
        .filter(|p| p.role == 0)
        .collect();

    let mut sellers: Vec<&Participant> = participants
        .iter()
        .filter(|p| p.role == 1)
        .collect();

    // Sort buyers descending by price, sellers ascending
    buyers.sort_by(|a, b| match b.price.cmp(&a.price) {
        core::cmp::Ordering::Equal => a.id.cmp(&b.id),
        other => other,
    });
    sellers.sort_by(|a, b| match a.price.cmp(&b.price) {
        core::cmp::Ordering::Equal => a.id.cmp(&b.id),
        other => other,
    });

    // Find clearing price
    let clearing_result = find_clearing_price(&buyers, &sellers);

    let (clearing_price, allocations) = match clearing_result {
        Some(result) => result,
        None => {
            // No trade possible
            return build_journal(participants, &buyers, &sellers);
        }
    };

    // Apply allocations to compute output balances
    let mut outputs = compute_outputs(participants, &allocations, clearing_price);

    // Build journal in circuit order (buyers first, then sellers)
    build_journal_with_outputs(participants, &buyers, &sellers, &mut outputs)
}

// Find uniform clearing price using marginal-crossing algorithm
fn find_clearing_price(
    buyers: &[&Participant],
    sellers: &[&Participant],
) -> Option<(u64, Vec<(u32, u64)>)> {
    if buyers.is_empty() || sellers.is_empty() {
        return None;
    }

    // Build price grid
    let mut prices: Vec<u64> = buyers.iter().map(|b| b.price).collect();
    prices.extend(sellers.iter().map(|s| s.price));
    prices.sort();
    prices.dedup();

    // Find p* where supply >= demand
    let mut p_star = None;
    for &p in &prices {
        let (demand, supply) = demand_supply_at(buyers, sellers, p);
        if supply >= demand {
            p_star = Some(p);
            break;
        }
    }

    let p_star = p_star?;

    // Qualified participants at p*
    let qualified_buyers: Vec<&Participant> = buyers
        .iter()
        .copied()
        .filter(|b| b.price >= p_star)
        .collect();

    let qualified_sellers: Vec<&Participant> = sellers
        .iter()
        .copied()
        .filter(|s| s.price <= p_star)
        .collect();

    if qualified_buyers.is_empty() || qualified_sellers.is_empty() {
        return None;
    }

    // Marginal prices
    let b_marg = qualified_buyers.last().unwrap().price; // Lowest qualified buyer
    let a_marg = qualified_sellers.last().unwrap().price; // Highest qualified seller

    // Clearing price = average of marginals
    let clearing_price = (b_marg + a_marg) / 2;

    if clearing_price == 0 {
        return None;
    }

    // Compute effective caps
    let mut buyer_caps: Vec<(u32, u64)> = Vec::new();
    let mut seller_caps: Vec<(u32, u64)> = Vec::new();

    let mut eff_demand = 0u64;
    for buyer in &qualified_buyers {
        let afford = buyer.in_coin / clearing_price;
        let cap = buyer.quantity.min(afford);
        buyer_caps.push((buyer.id, cap));
        eff_demand += cap;
    }

    let mut eff_supply = 0u64;
    for seller in &qualified_sellers {
        let cap = seller.quantity.min(seller.in_energy);
        seller_caps.push((seller.id, cap));
        eff_supply += cap;
    }

    let traded_total = eff_demand.min(eff_supply);

    if traded_total == 0 {
        return Some((clearing_price, Vec::new()));
    }

    // Allocate based on binding constraint
    let mut allocations: Vec<(u32, u64)> = Vec::new();

    if eff_demand >= eff_supply {
        // Supply binding: fill sellers, allocate buyers by price
        for (id, cap) in seller_caps {
            allocations.push((id, cap));
        }

        let mut remaining = traded_total;
        for buyer in &qualified_buyers {
            if remaining == 0 {
                break;
            }
            let cap = buyer_caps
                .iter()
                .find(|(id, _)| *id == buyer.id)
                .map(|(_, cap)| *cap)
                .unwrap_or(0);
            let take = cap.min(remaining);
            if take > 0 {
                allocations.push((buyer.id, take));
                remaining -= take;
            }
        }
    } else {
        // Demand binding: fill buyers, allocate sellers by price
        for (id, cap) in buyer_caps {
            allocations.push((id, cap));
        }

        let mut remaining = traded_total;
        for seller in &qualified_sellers {
            if remaining == 0 {
                break;
            }
            let cap = seller_caps
                .iter()
                .find(|(id, _)| *id == seller.id)
                .map(|(_, cap)| *cap)
                .unwrap_or(0);
            let take = cap.min(remaining);
            if take > 0 {
                allocations.push((seller.id, take));
                remaining -= take;
            }
        }
    }

    Some((clearing_price, allocations))
}

// Compute demand and supply at a given price
fn demand_supply_at(buyers: &[&Participant], sellers: &[&Participant], price: u64) -> (u64, u64) {
    let demand: u64 = buyers
        .iter()
        .filter(|b| b.price >= price)
        .map(|b| b.quantity)
        .sum();

    let supply: u64 = sellers
        .iter()
        .filter(|s| s.price <= price)
        .map(|s| s.quantity)
        .sum();

    (demand, supply)
}

// Compute output balances from allocations
fn compute_outputs(
    participants: &[Participant],
    allocations: &[(u32, u64)],
    clearing_price: u64,
) -> Vec<(u32, u64, u64)> {
    let mut outputs = Vec::new();

    for p in participants {
        let allocated = allocations
            .iter()
            .find(|(id, _)| *id == p.id)
            .map(|(_, amount)| *amount)
            .unwrap_or(0);

        let (out_coin, out_energy) = if p.role == 0 {
            // BUY: spend coins, gain energy
            if allocated > 0 {
                (
                    p.in_coin - (clearing_price * allocated),
                    p.in_energy + allocated,
                )
            } else {
                (p.in_coin, p.in_energy)
            }
        } else {
            // SELL: gain coins, spend energy
            if allocated > 0 {
                (
                    p.in_coin + (clearing_price * allocated),
                    p.in_energy - allocated,
                )
            } else {
                (p.in_coin, p.in_energy)
            }
        };

        outputs.push((p.id, out_coin, out_energy));
    }

    outputs
}

// Build journal with no trades
fn build_journal(
    participants: &[Participant],
    buyers: &[&Participant],
    sellers: &[&Participant],
) -> PublicJournal {
    let mut outputs_vec: Vec<(u32, u64, u64)> = participants
        .iter()
        .map(|p| (p.id, p.in_coin, p.in_energy))
        .collect();

    build_journal_with_outputs(
        participants,
        buyers,
        sellers,
        &mut outputs_vec,
    )
}

// Build journal in circuit order: buyers (desc price) then sellers (asc price)
fn build_journal_with_outputs(
    _participants: &[Participant],
    buyers_sorted: &[&Participant],
    sellers_sorted: &[&Participant],
    outputs: &mut [(u32, u64, u64)],
) -> PublicJournal {
    use std::collections::BTreeMap;

    // Map ID → output
    let mut output_map: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
    for (id, coin, energy) in outputs {
        output_map.insert(*id, (*coin, *energy));
    }

    // Build arrays in circuit order
    let mut in_coin = Vec::new();
    let mut in_energy = Vec::new();
    let mut out_coin = Vec::new();
    let mut out_energy = Vec::new();

    // Buyers first (already sorted descending)
    for buyer in buyers_sorted {
        in_coin.push(buyer.in_coin);
        in_energy.push(buyer.in_energy);

        let default_buyer = (buyer.in_coin, buyer.in_energy);
        let (oc, oe) = output_map.get(&buyer.id).unwrap_or(&default_buyer);
        out_coin.push(*oc);
        out_energy.push(*oe);
    }

    // Sellers next (already sorted ascending)
    for seller in sellers_sorted {
        in_coin.push(seller.in_coin);
        in_energy.push(seller.in_energy);

        let default_seller = (seller.in_coin, seller.in_energy);
        let (oc, oe) = output_map
            .get(&seller.id)
            .unwrap_or(&default_seller);
        out_coin.push(*oc);
        out_energy.push(*oe);
    }

    PublicJournal {
        in_coin,
        in_energy,
        out_coin,
        out_energy,
    }
}

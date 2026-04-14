#!/usr/bin/env python3
"""
Protocol_Prod Auction Scenario Generator

Generates auction scenarios for RISC Zero zkVM execution.

Usage:
    python3 generate_auction_scenario.py 10 -o scenarios/auction_N10.json
"""

import json
import random
import argparse
import sys

class AuctionScenarioGenerator:
    def __init__(self, num_participants: int):
        self.num_participants = num_participants
        self.buyer_ratio = 0.5
        self.num_buyers = int(num_participants * self.buyer_ratio)
        self.num_sellers = num_participants - self.num_buyers

        # Ensure at least one buyer and seller
        if self.num_buyers == 0 and num_participants > 1:
            self.num_buyers = 1
            self.num_sellers = num_participants - 1
        elif self.num_sellers == 0 and num_participants > 1:
            self.num_sellers = 1
            self.num_buyers = num_participants - 1

    def generate_scenario(self, scenario_name: str = "Generated Auction") -> dict:
        # Target clearing price (realistic energy market range)
        clearing_price = random.randint(45, 65)

        participants = []
        qualified_buyers = []
        qualified_sellers = []

        # Generate buyers
        for i in range(self.num_buyers):
            participant_id = len(participants)

            # 60% chance to be qualified
            is_qualified = random.random() < 0.6 or len(qualified_buyers) < max(1, self.num_buyers // 2)

            if is_qualified:
                price = clearing_price + random.randint(1, 20)
                quantity = random.randint(8, 25)
                qualified_buyers.append((participant_id, quantity))
            else:
                price = clearing_price - random.randint(1, 15)
                quantity = random.randint(5, 20)

            # Sufficient coins to afford the trade
            in_coin = price * quantity * 2 + random.randint(500, 1500)
            in_energy = random.randint(80, 180)

            participants.append({
                "id": participant_id,
                "role": 0,  # BUY
                "price": price,
                "quantity": quantity,
                "in_coin": in_coin,
                "in_energy": in_energy
            })

        # Generate sellers
        for i in range(self.num_sellers):
            participant_id = len(participants)

            is_qualified = random.random() < 0.6 or len(qualified_sellers) < max(1, self.num_sellers // 2)

            if is_qualified:
                price = clearing_price - random.randint(1, 20)
                quantity = random.randint(8, 25)
                qualified_sellers.append((participant_id, quantity))
            else:
                price = clearing_price + random.randint(1, 15)
                quantity = random.randint(5, 20)

            # Sufficient energy to sell
            in_coin = random.randint(1000, 3000)
            in_energy = quantity * 2 + random.randint(50, 150)

            participants.append({
                "id": participant_id,
                "role": 1,  # SELL
                "price": price,
                "quantity": quantity,
                "in_coin": in_coin,
                "in_energy": in_energy
            })

        # Balance supply and demand
        total_demand = sum(qty for _, qty in qualified_buyers)
        total_supply = sum(qty for _, qty in qualified_sellers)

        if total_demand > total_supply:
            excess = total_demand - total_supply
            self._adjust_quantities(participants, qualified_buyers, -excess)
        elif total_supply > total_demand:
            excess = total_supply - total_demand
            self._adjust_quantities(participants, qualified_sellers, -excess)

        # Recalculate for metadata
        total_traded = sum(participants[pid]["quantity"] for pid, _ in qualified_buyers)

        scenario = {
            "scenario_name": scenario_name,
            "description": f"{self.num_participants} participant auction ({self.num_buyers} buyers, {self.num_sellers} sellers)",
            "participants": participants
        }

        return scenario

    def _adjust_quantities(self, participants: list, qualified_list: list, adjustment: int):
        remaining_adjustment = abs(adjustment)

        for pid, _ in qualified_list:
            if remaining_adjustment <= 0:
                break

            current_qty = participants[pid]["quantity"]
            if adjustment < 0:
                reduction = min(remaining_adjustment, current_qty - 5)
                participants[pid]["quantity"] -= reduction
                remaining_adjustment -= reduction
            else:
                increase = min(remaining_adjustment, 10)
                participants[pid]["quantity"] += increase
                remaining_adjustment -= increase

    def save_scenario(self, scenario: dict, filename: str):
        with open(filename, 'w') as f:
            json.dump(scenario, f, indent=2)
        print(f"✓ Scenario saved to: {filename}")

    def print_summary(self, scenario: dict):
        print(f"\n{'='*60}")
        print(f"Generated: {scenario['scenario_name']}")
        print(f"{'='*60}")
        print(f"Participants: {len(scenario['participants'])}")

        buyers = [p for p in scenario['participants'] if p['role'] == 0]
        sellers = [p for p in scenario['participants'] if p['role'] == 1]

        print(f"  Buyers:  {len(buyers)}")
        print(f"  Sellers: {len(sellers)}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description='Generate auction scenarios for protocol_prod RISC Zero integration'
    )
    parser.add_argument('participants', type=int, help='Number of participants')
    parser.add_argument('-o', '--output', type=str,
                       help='Output file (default: scenarios/auction_N{N}.json)')
    parser.add_argument('--name', type=str,
                       help='Scenario name (default: N Participant Auction)')
    parser.add_argument('--seed', type=int, help='Random seed for reproducibility')
    parser.add_argument('-q', '--quiet', action='store_true', help='Suppress output')

    args = parser.parse_args()

    if args.participants < 2:
        print("Error: Need at least 2 participants")
        sys.exit(1)

    if args.seed:
        random.seed(args.seed)

    output_file = args.output or f"scenarios/auction_N{args.participants}.json"
    scenario_name = args.name or f"{args.participants} Participant Auction"

    generator = AuctionScenarioGenerator(args.participants)
    scenario = generator.generate_scenario(scenario_name)

    generator.save_scenario(scenario, output_file)

    if not args.quiet:
        generator.print_summary(scenario)


if __name__ == "__main__":
    main()

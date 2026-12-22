"""Demo data: a small-business database and file share to back up.

Everything is generated (no real people or companies). The tables look like a small
parts supplier: customers, products, orders, order lines and invoices.
"""

from __future__ import annotations

import random
from pathlib import Path

from .pg import PgError, PgTools

SCHEMA = [
    "CREATE SCHEMA shop",
    """CREATE TABLE shop.customers (
        id integer PRIMARY KEY,
        name text NOT NULL,
        email text NOT NULL UNIQUE,
        created_at timestamptz NOT NULL
    )""",
    """CREATE TABLE shop.products (
        id integer PRIMARY KEY,
        sku text NOT NULL UNIQUE,
        name text NOT NULL,
        price_cents integer NOT NULL CHECK (price_cents > 0)
    )""",
    """CREATE TABLE shop.orders (
        id integer PRIMARY KEY,
        customer_id integer NOT NULL REFERENCES shop.customers(id),
        ordered_at timestamptz NOT NULL,
        status text NOT NULL
    )""",
    """CREATE TABLE shop.order_items (
        order_id integer NOT NULL REFERENCES shop.orders(id),
        line_no integer NOT NULL,
        product_id integer NOT NULL REFERENCES shop.products(id),
        quantity integer NOT NULL CHECK (quantity > 0),
        PRIMARY KEY (order_id, line_no)
    )""",
    """CREATE TABLE shop.invoices (
        id integer PRIMARY KEY,
        order_id integer NOT NULL UNIQUE REFERENCES shop.orders(id),
        total_cents bigint NOT NULL,
        paid boolean NOT NULL DEFAULT false
    )""",
    "CREATE INDEX ON shop.orders (customer_id)",
    "CREATE INDEX ON shop.order_items (product_id)",
]


def seed_database(pg: PgTools, customers: int = 500, orders: int = 5000) -> dict[str, int]:
    """(Re)create the ``shop`` schema with deterministic generated data."""
    products = 200
    with pg.connect() as conn:
        if conn.execute("SELECT 1 FROM pg_namespace WHERE nspname='shop'").fetchone():
            raise PgError("refusing to replace an existing shop schema")
        for statement in SCHEMA:
            conn.execute(statement)  # type: ignore[arg-type]
        conn.execute(
            """INSERT INTO shop.customers
               SELECT g, 'Customer ' || g, 'customer' || g || '@example.test',
                      timestamptz '2024-01-01' + g * interval '37 minutes'
               FROM generate_series(1, %s) g""",
            (customers,),
        )
        conn.execute(
            """INSERT INTO shop.products
               SELECT g, 'SKU-' || lpad(g::text, 5, '0'), 'Part #' || g, 199 + (g * 731) %% 50000
               FROM generate_series(1, %s) g""",
            (products,),
        )
        conn.execute(
            """INSERT INTO shop.orders
               SELECT g, 1 + (g * 7919) %% %s,
                      timestamptz '2024-02-01' + g * interval '2 hours',
                      (ARRAY['new','paid','shipped','cancelled'])[1 + g %% 4]
               FROM generate_series(1, %s) g""",
            (customers, orders),
        )
        conn.execute(
            """INSERT INTO shop.order_items
               SELECT o, l, 1 + (o * 31 + l * 17) %% %s, 1 + (o + l) %% 9
               FROM generate_series(1, %s) o, generate_series(1, 1 + o %% 4) l""",
            (products, orders),
        )
        conn.execute(
            """INSERT INTO shop.invoices
               SELECT o.id, o.id, sum(i.quantity * p.price_cents), o.status IN ('paid','shipped')
               FROM shop.orders o
               JOIN shop.order_items i ON i.order_id = o.id
               JOIN shop.products p ON p.id = i.product_id
               WHERE o.status <> 'cancelled'
               GROUP BY o.id"""
        )
        conn.commit()
        return pg.row_counts(conn)


def seed_files(root: Path, count: int = 60, seed: int = 7) -> int:
    """Create a small office file share: text notes, CSV exports and binary 'scans'."""
    if root.is_symlink() or (root.exists() and (not root.is_dir() or any(root.iterdir()))):
        raise PgError("sample files require an empty directory")
    (root / "shared").mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)  # noqa: S311 - demo content, not security
    folders = ["invoices/2025", "invoices/2026", "hr/policies", "shared/scans", "exports"]
    for i in range(count):
        folder = root / folders[i % len(folders)]
        folder.mkdir(parents=True, exist_ok=True)
        kind = i % 3
        if kind == 0:
            path = folder / f"note-{i:03d}.txt"
            path.write_text(f"Demo document {i}\n" + "lorem ipsum " * rng.randint(5, 400))
        elif kind == 1:
            path = folder / f"export-{i:03d}.csv"
            lines = ["id,amount,status"] + [
                f"{n},{rng.randint(100, 99999)},{rng.choice(['open', 'paid'])}"
                for n in range(rng.randint(10, 500))
            ]
            path.write_text("\n".join(lines) + "\n")
        else:
            path = folder / f"scan-{i:03d}.bin"
            path.write_bytes(rng.randbytes(rng.randint(1_000, 200_000)))
    (root / "shared" / "~$lockfile.tmp").write_text("office lock file, excluded by config\n")
    return count

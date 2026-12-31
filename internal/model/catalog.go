package model

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"slices"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// UseCatalog adds the installation's own products stored in the database.
func UseCatalog(ctx context.Context, q vault.Querier) error {
	own := map[string]catalog.Product{}
	_, err := vault.Read(ctx, q, "SELECT name, data FROM catalog", func(r *sql.Rows, _ *struct{}) error {
		var n, d string
		if err := r.Scan(&n, &d); err != nil {
			return err
		}
		var p catalog.Product
		err := json.Unmarshal([]byte(d), &p)
		own[n] = p
		return err
	})
	if err == nil {
		catalog.Add(own)
	}
	return err
}

// LoadCatalog saves the installation's own products, replacing those that already had the same name.
func LoadCatalog(ctx context.Context, b *vault.Vault, raw []byte) ([]string, error) {
	m, err := catalog.Read(raw)
	if err != nil {
		return nil, err
	}
	for n := range m {
		if catalog.Has(n) && !catalog.Of(n).Own {
			return nil, msg.E("«{name}» is already in the general catalog.", "name", n)
		}
	}
	names := slices.Sorted(maps.Keys(m))
	err = b.Tx(ctx, func(tx *sql.Tx) error {
		for _, n := range names {
			d, err := json.Marshal(m[n])
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO catalog VALUES(?,?)", n, string(d)); err != nil {
				return err
			}
			// If it was already entered but could not be evaluated, now it can.
			if _, err := tx.ExecContext(ctx, "UPDATE inventory SET product=? WHERE lower(product)=?", n, catalog.Unlisted+n); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return names, UseCatalog(ctx, b)
}

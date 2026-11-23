
import sqlite3
from pathlib import Path

# Localizamos la base de datos del proyecto.
DB_PATH = Path(__file__).resolve().parent / "database" / "database.db"


def mostrar_tabla(cursor, tabla):
    print("\n" + "=" * 60)
    print(f"TABLA: {tabla.upper()}")
    print("=" * 60)

    cursor.execute(f"SELECT * FROM {tabla}")
    columnas = [columna[0] for columna in cursor.description]

    filas = cursor.fetchall()

    if not filas:
        print("No hay registros.")
        return

    for fila in filas:
        print("\n------------------------------")
        for columna, valor in zip(columnas, fila):
            # Evitamos imprimir datos binarios enormes.
            if isinstance(valor, bytes):
                valor = f"<datos binarios: {len(valor)} bytes>"
            print(f"{columna}: {valor}")


def main():
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    print(f"BASE DE DATOS: {DB_PATH}")

    mostrar_tabla(cursor, "users")
    mostrar_tabla(cursor, "releases")

    connection.close()


if __name__ == "__main__":
    main()

# SLE4442 Manager

A comprehensive tool for reading, writing, and managing SLE4442 smart cards with both GUI (PyQt5) and CLI support.

<p align="center"><img width="700" alt="SLE4442 Manager GUI" src="images/read_memory.png" /></p>


## Acknowledgments

Thanks to [@luu176](https://github.com/luu176/SLE4442-Card-Manager) and [@hvfrancesco](https://github.com/hvfrancesco/SLE4442-card-manager) for their previous work.

## Features
- **Read and Write card memory**
- **Interactive byte-by-byte editing** with highlighting of unsaved changes
- **Configurable memory grid** (8, 16 or 32 columns)
- **Import/Export** raw HEX format files
- **Read security memory** (error counter and protection bits)
- **Unlock and Change PSC** (PIN)
- **Send raw APDU commands** for advanced operations
- **Multiple reader support** with automatic detection
- **APDU logging** for debugging
- **Full CLI support** for automation and scripting
- **Optional Windows XP theme** (Settings > Theme)

## Screenshots

### Interactive Memory Grid
<p align="center"><img width="700" alt="Interactive memory grid with 32 columns" src="images/grid.png" /></p>

### Read Operations
<p align="center"><img width="700" alt="Read card memory" src="images/read_memory.png" /></p>

### Export and Import
<p align="center"><img width="700" alt="Export card memory to a .hex file" src="images/export.png" /></p>
<p align="center"><img width="700" alt="Import a .hex file" src="images/import.png" /></p>

### Write Operations
<p align="center"><img width="700" alt="Write to card" src="images/write_card.png" /></p>

### Write One or More Bytes
<p align="center"><img width="700" alt="Write individual modified bytes to the card" src="images/write_memory.png" /></p>

### PIN Management and Exception Handling
<p align="center"><img width="700" alt="PIN unlock and error handling" src="images/pin_error.png" /></p>

### Raw APDU and Logs
<p align="center"><img width="700" alt="Raw APDU commands and logging" src="images/raw_apdu.png" /></p>

### Windows XP Theme
<p align="center"><img width="700" alt="Windows XP Theme" src="images/windowsxp_theme.png" /></p>

## Quick Start

```bash
pip install pyscard
pip install PyQt5 # Optional, for GUI mode

# Or install the tested versions of both
pip install -r requirements.txt

python sle4442_manager.py
python sle4442_manager.py --nogui # for CLI mode
```

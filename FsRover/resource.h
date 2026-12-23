/*
 *  Rover -- Filesystem browser for Windows
 *  Copyright (C) 2026  A1ive
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/* String IDs shared by FsRover.rc and main.cpp.  Every user-visible
   string lives in the stringtable (one locale/*.rc2 per language); the
   IDS_FMT_* entries are printf format strings and must keep the same
   specifiers in the same order in every language.  */

#ifndef FSROVER_RESOURCE_H
#define FSROVER_RESOURCE_H	1

#define IDI_APP			1

/* Embedded Dokan runtime for the build architecture: user-mode library
   and kernel driver.
   Only the matching architecture is bundled.
   See FsRover.rc and dokanfs.cpp.  */
#define IDR_DOKAN_DLL		210
#define IDR_DOKAN_SYS		211

/* Bundled help page (FsRover\help.md), UTF-8 markdown shown by the
   markdown viewer.  See mdview.cpp: a help.md next to the executable
   overrides it.  */
#define IDR_HELP_MD		212

#define IDC_STATIC		-1

/* File properties dialog  */
#define IDD_PROPS		101

/* Hex viewer: offset navigation plus one virtual list view, resizable.  */
#define IDD_HEX			102

/* Cryptodisk unlock (LUKS/LUKS2): passphrase or key file.  */
#define IDD_CRYPTO		103

/* Text viewer: encoding/wrap/line-number/font bar + RichEdit body.  */
#define IDD_TEXT		104

/* Image viewer: empty template, the client area is drawn with D2D.  */
#define IDD_IMAGE		105

/* About box: logo, version/copyright, third-party credits.  */
#define IDD_ABOUT		106

/* Supported features: one read-only edit filled at runtime.  */
#define IDD_SUPPORT		107

/* Dokan mount options: drive-letter picker + open-in-Explorer switch.  */
#define IDD_DOKANMOUNT		108

/* Disk/partition properties: buttons only, the sheet itself is painted.  */
#define IDD_DISKPROPS		109

/* Markdown preview: one read-only RichEdit filling the client area.  */
#define IDD_MD			110

/* VeraCrypt/TrueCrypt unlock: passphrase plus the parameters such a
   volume does not store (PIM, PRF, TrueCrypt mode, hidden/backup header).  */
#define IDD_VERACRYPT		111

/* Plain dm-crypt mount: cipher spec, hash, key size, sector size, secret.  */
#define IDD_PLAINMOUNT		112

/* Disk S.M.A.R.T.: a painted summary sheet above the attribute list.  */
#define IDD_SMART		113

/* About-box easter egg: software-rendered 8-bit Mars runner.  */
#define IDD_GAME		114

/* Session plugin settings and inspector results. */
#define IDD_PLUGINS		115
#define IDD_SHELL		118
#define IDC_SHELL_ENABLE	1603
#define IDC_SHELL_LIST		1604
#define IDC_SHELL_MOUNT		1606
#define IDC_SHELL_TRUST		1605
#define IDS_SHELL_PREVIEW	1643
#define IDS_SHELL_ENABLE	1644
#define IDS_SHELL_TRUST	1645
#define IDS_SHELL_NONE	1646
#define IDS_SHELL_FILE	1647
#define IDS_SHELL_DENIED	1648
#define IDS_SHELL_GONE	1649
#define IDS_SHELL_TIMEOUT	1650
#define IDS_SHELL_UNKNOWN	1651
#define IDS_SHELL_MOUNT		1652
#define IDS_SHELL_EXPOSE	1653
#define IDS_SHELL_BUSY		1654
#define IDS_SHELL_MISMATCH	1655
#define IDD_BITMAP		119
#define IDC_BM_PREV		1660
#define IDC_BM_NEXT		1661
#define IDC_BM_PAGE		1662
#define IDC_BM_TOTAL		1663
#define IDC_BM_FIT		1664
#define IDC_BM_WIDTH		1665
#define IDC_BM_SMALLER		1666
#define IDC_BM_LARGER		1667
#define IDC_BM_ACTUAL		1668
#define IDC_BM_COPY		1669
#define IDC_BM_STATUS		1670
#define IDC_BM_CANVAS		1671
#define IDS_BITMAP_TRUST	1672
#define IDS_BITMAP_FIT		1673
#define IDS_BITMAP_WIDTH	1674
#define IDS_BITMAP_LIMIT	1675
#define IDS_BITMAP_BAD		1676
#define IDD_WEB			117
#define IDS_OPEN_WITH		1640
#define IDS_WEB_TRUST		1641
#define IDS_WEB_LIMIT		1642
#define IDD_INSPECT		116
#define IDC_PLUGIN_LIST		1600
#define IDC_PLUGIN_DETAIL	1601
#define IDC_PLUGIN_SESSION	1602
#define IDC_REPORT_GROUPS	1620
#define IDC_REPORT_ROWS		1621
#define IDC_REPORT_COPY		1622
#define IDC_REPORT_JSON		1623
#define IDC_REPORT_HEX		1624
#define IDC_PROPS_INSPECT	1625
#define IDC_REPORT_BASE		1626
#define IDS_REPORT_VALUE	1630
#define IDS_REPORT_WARN		1631
#define IDS_REPORT_ERROR	1632
#define IDS_REPORT_JSON		1633
#define IDS_REPORT_UNSUPPORTED	1634
#define IDS_DIAGNOSE		1635
#define IDS_DIAG_TRUST		1636
#define IDS_DIAG_UNSUPPORTED	1637
#define IDS_DIAG_BUSY		1639
#define IDS_DIAG_GONE		1638
#define IDS_PLUGINS		1610
#define IDS_INSPECT		1611
#define IDS_PLUGIN_ENABLED	1612
#define IDS_PLUGIN_VERSION	1613
#define IDS_PLUGIN_TRUST	1614
#define IDS_PLUGIN_LOCATION	1615
#define IDS_PLUGIN_ADMIN	1616
#define IDS_PLUGIN_SESSION	1617
#define IDS_PLUGIN_EMPTY	1618

#define IDC_TEXT_EDIT		1301
#define IDC_TEXT_ENC_LABEL	1302
#define IDC_TEXT_ENCODING	1303
#define IDC_TEXT_WRAP		1304
#define IDC_TEXT_LINENUM	1305
#define IDC_TEXT_FONT		1306
#define IDC_TEXT_INFO		1307

#define IDC_MD_EDIT		1801

#define IDC_HEX_LIST		1101
#define IDC_HEX_OFFSET_LABEL	1102
#define IDC_HEX_OFFSET_EDIT	1103
#define IDC_HEX_GO		1104
#define IDC_HEX_PREV		1105
#define IDC_HEX_NEXT		1106

#define IDC_CRYPTO_INFO		1201
#define IDC_CRYPTO_PASS		1202
#define IDC_CRYPTO_USEKEYFILE	1203
#define IDC_CRYPTO_KEYFILE	1204
#define IDC_CRYPTO_BROWSE	1205
#define IDC_CRYPTO_PROGRESS	1206

#define IDC_VC_INFO		1221
#define IDC_VC_PASS		1222
#define IDC_VC_KEYFILES		1223
#define IDC_VC_BROWSE		1224
#define IDC_VC_CLEARKEYS	1225
#define IDC_VC_PIM		1226
#define IDC_VC_PRF		1227
#define IDC_VC_TRUECRYPT	1228
#define IDC_VC_HIDDEN		1229
#define IDC_VC_BACKUP		1230
#define IDC_VC_PROGRESS		1231

#define IDC_PM_INFO		1241
#define IDC_PM_CIPHER		1242
#define IDC_PM_HASH		1243
#define IDC_PM_KEYBITS		1244
#define IDC_PM_SECTOR		1245
#define IDC_PM_PASS		1246
#define IDC_PM_USEKEYFILE	1247
#define IDC_PM_KEYFILE		1248
#define IDC_PM_BROWSE		1249
#define IDC_PM_KEYOFFSET	1250
#define IDC_PM_OFFSET		1251
#define IDC_PM_SKIP		1252

#define IDC_ABOUT_ICON		1401
#define IDC_ABOUT_NAME		1402
#define IDC_ABOUT_CREDITS_LABEL	1403
#define IDC_ABOUT_CREDITS	1404
#define IDC_ABOUT_URL		1405
#define IDC_ABOUT_LICENSE	1406

#define IDC_SUPPORT_TEXT	1501

#define IDC_DOKAN_INFO		1601
#define IDC_DOKAN_LETTER_LABEL	1602
#define IDC_DOKAN_LETTER	1603
#define IDC_DOKAN_EXPLORER	1604

#define IDC_DISKPROPS_COPY	1702

#define IDC_SMART_LIST		1901
#define IDC_SMART_REFRESH	1902
#define IDC_SMART_HEX		1903

#define IDC_PROPS_TYPE		1001
#define IDC_PROPS_MD5		1002
#define IDC_PROPS_SHA1		1003
#define IDC_PROPS_CRC32		1004
#define IDC_PROPS_CRC64		1005
#define IDC_PROPS_SHA256	1006
#define IDC_PROPS_SHA512	1007
#define IDC_PROPS_CALC		1008
#define IDC_PROPS_COPY		1009
#define IDC_PROPS_PROGRESS	1010
#define IDC_PROPS_STATUS	1011
#define IDC_PROPS_RESULT	1012
#define IDC_PROPS_INODE		1013
#define IDC_PROPS_BLAKE3	1014
#define IDC_PROPS_BLAKE2SP	1015

#define IDS_APP_TITLE		1
#define IDS_BTN_REFRESH		2
#define IDS_BTN_EXTRACT		3
#define IDS_BTN_UP		4
#define IDS_BTN_CANCEL		5
#define IDS_COL_NAME		6
#define IDS_COL_SIZE		7
#define IDS_COL_MODIFIED	8
#define IDS_MENU_EXTRACT	9
#define IDS_MENU_MOUNT		10
#define IDS_MENU_UNMOUNT	11
#define IDS_STATUS_STARTING	12
#define IDS_STATUS_LISTING	13
#define IDS_STATUS_ENUM		14
#define IDS_STATUS_EXTRACTING	15
#define IDS_STATUS_CANCELLING	16
#define IDS_STATUS_NOTHING	17
#define IDS_STATUS_MOUNTING	18
#define IDS_STATUS_UNMOUNTING	19
#define IDS_FMT_DEVICES		20
#define IDS_FMT_ITEMS		21
#define IDS_FMT_EXTRACT_DONE	22
#define IDS_FMT_EXTRACT_PROG	23
#define IDS_FMT_MOUNTED		24
#define IDS_FMT_UNMOUNTED	25
#define IDS_PICK_FOLDER		26
#define IDS_MENU_DOKAN_MOUNT	27
#define IDS_MENU_DOKAN_UNMOUNT	28
#define IDS_FMT_DOKAN_MOUNTED	29
#define IDS_FMT_TRAY_UNMOUNT	30
#define IDS_ASK_UNMOUNT_ALL	31
#define IDS_TRAY_OPEN		32
#define IDS_TRAY_EXIT		33
#define IDS_MENU_PROPS		34
#define IDS_PROPS_CALCULATING	35
#define IDS_PROPS_COMPLETE	36
#define IDS_PROPS_SELECT_ONE	37
#define IDS_MENU_HEX		38
#define IDS_HEX_TITLE		39
#define IDS_HEX_OFFSET		40
#define IDS_HEX_TEXT		41
#define IDS_SIZE_SYMLINK	42
#define IDS_FMT_CRYPTO_TITLE	43
#define IDS_CRYPTO_BADKEY	44
#define IDS_CRYPTO_KEYFILE	45
#define IDS_MENU_COPY_NAME	46
#define IDS_MENU_COPY_PATH	47
#define IDS_HEX_GO		48
#define IDS_MENU_MOUNT_DECOMP	49
#define IDS_MENU_TEXT		50
#define IDS_TEXT_TITLE		51
#define IDS_TEXT_ENCODING	52
#define IDS_TEXT_WRAP		53
#define IDS_TEXT_LINENUM	54
#define IDS_TEXT_FONT		55
#define IDS_TEXT_AUTO		56
#define IDS_TEXT_LOADING	57
#define IDS_FMT_TEXT_INFO	58
#define IDS_FMT_TEXT_TRUNC	59
#define IDS_ASK_TEXT_BIG	60
#define IDS_ASK_TEXT_BIN	61
#define IDS_MENU_IMAGE		62
#define IDS_IMAGE_TITLE		63
#define IDS_IMAGE_BAD		64
#define IDS_IMAGE_TOOBIG	65
#define IDS_IMAGE_NO_D2D	66
#define IDS_MENU_FILE		67
#define IDS_MENU_SELECTION	68
#define IDS_MENU_DOKAN		69
#define IDS_MENU_HELP		70
#define IDS_MENU_SEL_ALL	71
#define IDS_MENU_SEL_INVERT	72
#define IDS_DOKAN_NONE		73
#define IDS_DOKAN_UNAVAILABLE	74
#define IDS_MENU_SUPPORT	75
#define IDS_MENU_ABOUT		76
#define IDS_ABOUT_CREDITS	77
#define IDS_SUPPORT_FS		78
#define IDS_SUPPORT_PARTMAP	79
#define IDS_SUPPORT_DISKFILTER	80
#define IDS_SUPPORT_CRYPTODISK	81
#define IDS_SUPPORT_IOFILTER	82
#define IDS_DOKAN_INSTALL	83
#define IDS_DOKAN_INSTALLING	84
#define IDS_DOKAN_INSTALL_OK	85
#define IDS_FMT_DOKAN_INSTALL_FAIL	86
#define IDS_DOKAN_LETTER	87
#define IDS_DOKAN_OPEN_EXPLORER	88
#define IDS_DP_DEVICE		89
#define IDS_DP_FS		90
#define IDS_DP_UUID		91
#define IDS_DP_LABEL		92
#define IDS_DP_SIZE		93
#define IDS_DP_LBA		94
#define IDS_DP_SECTOR		95
#define IDS_DP_PARENT_FILE	96
#define IDS_DP_PARENTS		97
#define IDS_DP_UNKNOWN		98
#define IDS_DP_COPY		99
#define IDS_DP_PARENT_DEV	100
#define IDS_FMT_EXTRACT_LINKS	101
#define IDS_MENU_TIMESTAMPS	102
#define IDS_BTN_BACK		103
#define IDS_BTN_FWD		104
#define IDS_MENU_SHORTCUTS	105
#define IDS_KEY_LIST		106
#define IDS_DP_TYPE		107
#define IDS_DP_COLON		108
#define IDS_DP_FREE		109
#define IDS_DP_T_DISK		110
#define IDS_DP_T_PART		111
#define IDS_DP_T_IMAGE		112
#define IDS_DP_T_VOLUME		113
#define IDS_DP_T_CRYPTO		114
#define IDS_DP_T_PSEUDO		115
#define IDS_MENU_EXPORT		116
#define IDS_PICK_IMAGE		117
#define IDS_FILTER_IMAGE	118
#define IDS_STATUS_EXPORTING	119
#define IDS_FMT_EXPORT_PROG	120
#define IDS_FMT_EXPORT_DONE	121
#define IDS_MENU_OPEN_IMAGE	122
#define IDS_MENU_OPEN_IMAGE_DECOMP	123
#define IDS_PICK_OPEN_IMAGE	124
#define IDS_FILTER_OPEN_IMAGE	125
#define IDS_FILTER_ALL		126
#define IDS_MENU_RUNAS		127
#define IDS_ELEVATE_FAILED	128
#define IDS_DOKAN_NEED_ADMIN	129
#define IDS_DOKAN_WOW64		130
#define IDS_FMT_MOUNT_BACKEND	190
#define IDS_MOUNT_UNAVAILABLE	191
#define IDS_FILTER_CUE		192
#define IDS_FMT_ITEMS_FILTERED	193
#define IDS_MENU_MARKDOWN	131
#define IDS_MD_TITLE		132
#define IDS_MD_ASK_LINK		133
#define IDS_FMT_MD_TRUNC	134
#define IDS_CMDLINE_USAGE	135
#define IDS_FMT_CMDLINE_ARG	136
#define IDS_MENU_HELPDOC	137
#define IDS_MENU_VERACRYPT	138
#define IDS_FMT_VC_TITLE	139
#define IDS_VC_BADKEY		140
#define IDS_VC_KEYFILES		141
#define IDS_VC_PRF_AUTO		142
#define IDS_VC_BADPIM		143
#define IDS_MENU_PLAINMOUNT	150
#define IDS_FMT_PM_TITLE	151
#define IDS_PM_FAILED		152
#define IDS_PM_KEYFILE		153
#define IDS_PM_BADPARAM		154
#define IDS_PM_HASH_NONE	155
#define IDS_PROPS_NO_INODE	144
#define IDS_MENU_SMART		160
#define IDS_SM_TITLE		161
#define IDS_SM_HEALTH		162
#define IDS_SM_TEMPERATURE	163
#define IDS_SM_GOOD		164
#define IDS_SM_CAUTION		165
#define IDS_SM_BAD		166
#define IDS_SM_UNKNOWN		167
#define IDS_SM_FIRMWARE		168
#define IDS_SM_SERIAL		169
#define IDS_SM_INTERFACE	170
#define IDS_SM_MODE		171
#define IDS_SM_DRIVE		172
#define IDS_SM_STANDARD		173
#define IDS_SM_FEATURES		174
#define IDS_SM_READS		175
#define IDS_SM_WRITES		176
#define IDS_SM_NAND		177
#define IDS_SM_BUFFER		178
#define IDS_SM_RPM		179
#define IDS_SM_POWER_COUNT	180
#define IDS_SM_POWER_HOURS	181
#define IDS_SM_ATTR		182
#define IDS_SM_NO_DATA		183
#define IDS_SM_HEX		184
#define IDS_FMT_EXTRACT_ERRORS	185
#define IDS_MENU_SETTINGS	186
#define IDS_MENU_FS_ENCODING	187
#define IDS_BACKEND_START_FAILED	188
#define IDS_BACKEND_STOP_FAILED	189

#define IDS_MAP_TITLE	1500
#define IDS_MAP_LOADING	1501
#define IDS_MAP_PARTIAL	1503
#define IDS_MAP_COPY	1505
#define IDS_MAP_GROUP	1506
#define IDS_MAP_LOGICAL	1507
#define IDS_MAP_LENGTH	1508
#define IDS_MAP_TYPE	1509
#define IDS_MAP_DEVICE	1510
#define IDS_MAP_SPACE	1511
#define IDS_MAP_OFFSET	1512
#define IDS_MAP_STORED	1513
#define IDS_MAP_ENCODING	1514
#define IDS_MAP_DECODED_OFFSET	1515
#define IDS_MAP_DECODED_LENGTH	1516
#define IDS_MAP_CLOSE	1550
#define IDS_MAP_DETAILS	1551
#define IDS_MAP_SUM_SIZE	1552
#define IDS_MAP_SUM_EXTENTS	1553
#define IDS_MAP_SUM_FRAGMENTS	1554
#define IDS_MAP_COL_RANGE	1555
#define IDS_MAP_COL_SIZE	1556
#define IDS_MAP_COL_STATUS	1557
#define IDS_MAP_COL_LOCATION	1558
#define IDS_MAP_FS_LOGICAL	1559
#define IDS_MAP_SHARED	1560
#define IDS_MAP_CAT_DATA	1561
#define IDS_MAP_CAT_UNWRITTEN	1562
#define IDS_MAP_CAT_HOLE	1563
#define IDS_MAP_CAT_ZERO	1564
#define IDS_MAP_CAT_INLINE	1565
#define IDS_MAP_CAT_ENCODED	1566
#define IDS_MAP_CAT_UNKNOWN	1567
#define IDS_MENU_EFIVARS	1570
#define IDS_EFIVARS_WARN	1571
#define IDS_EFIVARS_ASK	1572
#define IDS_EFIVARS_ASK_RESTART	1573
#define IDS_FMT_EFIVARS_FAILED	1574

#define IDS_LOST_MENU	1520
#define IDS_LOST_TITLE	1521
#define IDS_LOST_NOTE	1522
#define IDS_LOST_EXT_BACKUP	1523
#define IDS_LOST_SEARCH	1524
#define IDS_LOST_STOP	1525
#define IDS_LOST_OPEN	1526
#define IDS_LOST_CLOSE	1527
#define IDS_LOST_FMT_SCANNING	1528
#define IDS_LOST_FMT_DONE	1529
#define IDS_LOST_FMT_STOPPED	1530
#define IDS_LOST_FMT_OPENED	1531
#define IDS_LOST_COL_OFFSET	1532
#define IDS_LOST_COL_SIZE	1533
#define IDS_LOST_COL_TYPE	1534
#define IDS_LOST_COL_FS	1535
#define IDS_LOST_COL_LABEL	1536
#define IDS_LOST_COL_FLAGS	1537
#define IDS_LOST_COL_UUID	1538
#define IDS_LOST_F_VERIFIED	1539
#define IDS_LOST_F_BACKUP	1540
#define IDS_LOST_F_TABLE	1541
#define IDS_LOST_F_EXISTING	1542
#define IDS_LOST_F_OVERLAP	1543
#define IDS_LOST_F_TRUNCATED	1544
#define IDS_LOST_DEEP	1545

#endif /* ! FSROVER_RESOURCE_H */

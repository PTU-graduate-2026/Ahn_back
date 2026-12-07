-- 운영 DB(safelinkdb) 구조 스냅샷 (mysqldump --no-data), 2026-10-21 기준
-- 로컬 DB를 운영과 같은 구조로 만들 때 사용한다. 주의: 기존 테이블을 DROP 후 다시 만든다.
-- 사용법: mysql -u root -p safelinkdb < sql/schema.sql
-- 구조가 바뀌면 sql/ 에 변경 SQL을 추가하고, 이 파일도 다시 뽑아서 갱신한다.

/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;

DROP TABLE IF EXISTS `lib_list`;
CREATE TABLE `lib_list` (
  `LIB_SEQ` int(11) NOT NULL AUTO_INCREMENT,
  `PRJ_SEQ` int(11) NOT NULL,
  `LIB_NM` varchar(100) NOT NULL,
  `CUR_VER` varchar(50) NOT NULL,
  `LIB_TYPE` varchar(20) NOT NULL,
  `VULN_YN` char(1) NOT NULL,
  PRIMARY KEY (`LIB_SEQ`),
  KEY `PRJ_SEQ` (`PRJ_SEQ`),
  CONSTRAINT `lib_list_ibfk_1` FOREIGN KEY (`PRJ_SEQ`) REFERENCES `project_bas` (`PRJ_SEQ`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

DROP TABLE IF EXISTS `memb_mg`;
CREATE TABLE `memb_mg` (
  `MEMB_SEQ` int(11) NOT NULL AUTO_INCREMENT,
  `MEMB_ID` varchar(50) NOT NULL,
  `memb_pwd` varchar(128) NOT NULL,
  `MEMB_NM` varchar(50) NOT NULL,
  `MEMB_EMAIL` varchar(100) NOT NULL,
  `SALT` varchar(128) NOT NULL,
  `CRE_DT` datetime DEFAULT current_timestamp(),
  `LGN_FA` int(11) DEFAULT 0,
  `LOCK_DT` datetime DEFAULT NULL,
  `stat_cd` varchar(1) DEFAULT NULL,
  `PROVIDER` varchar(20) NOT NULL DEFAULT 'LOCAL',
  PRIMARY KEY (`MEMB_SEQ`),
  UNIQUE KEY `UK_MEMB_ID` (`MEMB_ID`),
  UNIQUE KEY `UKmidp3fg6n64u7562ghxq56cem` (`MEMB_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

DROP TABLE IF EXISTS `password_reset_token`;
CREATE TABLE `password_reset_token` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `memb_seq` bigint(20) NOT NULL,
  `token` varchar(100) NOT NULL,
  `expiry_dt` datetime NOT NULL,
  `used` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  UNIQUE KEY `token` (`token`),
  UNIQUE KEY `UKg0guo4k8krgpwuagos61oc06j` (`token`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

DROP TABLE IF EXISTS `project_bas`;
CREATE TABLE `project_bas` (
  `PRJ_SEQ` int(11) NOT NULL AUTO_INCREMENT,
  `MEMB_SEQ` int(11) NOT NULL,
  `PRJ_NM` varchar(100) NOT NULL,
  `FILE_NM` varchar(255) NOT NULL,
  `SCAN_STAT` char(1) NOT NULL,
  `VULN_CNT` int(11) DEFAULT 0,
  `REG_DT` datetime DEFAULT current_timestamp(),
  `PRJ_UUID` varchar(36) NOT NULL,
  `FILE_PATH` varchar(500) DEFAULT NULL,
  PRIMARY KEY (`PRJ_SEQ`),
  UNIQUE KEY `UK_PRJ_UUID` (`PRJ_UUID`),
  KEY `MEMB_SEQ` (`MEMB_SEQ`),
  CONSTRAINT `project_bas_ibfk_1` FOREIGN KEY (`MEMB_SEQ`) REFERENCES `memb_mg` (`MEMB_SEQ`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

DROP TABLE IF EXISTS `sbom_component`;
CREATE TABLE `sbom_component` (
  `component_seq` bigint(20) NOT NULL AUTO_INCREMENT,
  `file_seq` bigint(20) DEFAULT NULL,
  `license` varchar(255) DEFAULT NULL,
  `pkg_name` varchar(255) DEFAULT NULL,
  `pkg_type` varchar(255) DEFAULT NULL,
  `pkg_version` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`component_seq`),
  KEY `idx_sbom_component_file_seq` (`file_seq`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

DROP TABLE IF EXISTS `sbom_file`;
CREATE TABLE `sbom_file` (
  `file_seq` bigint(20) NOT NULL AUTO_INCREMENT,
  `file_nm` varchar(255) DEFAULT NULL,
  `file_path` varchar(255) DEFAULT NULL,
  `file_size` bigint(20) DEFAULT NULL,
  `memb_seq` bigint(20) DEFAULT NULL,
  `status` varchar(255) DEFAULT NULL,
  `upload_dt` datetime(6) DEFAULT NULL,
  `source_type` varchar(20) NOT NULL DEFAULT 'UPLOAD',
  `repo_full_nm` varchar(200) DEFAULT NULL,
  `repo_branch` varchar(200) DEFAULT NULL,
  `repo_commit_sha` varchar(64) DEFAULT NULL,
  `prev_file_seq` bigint(20) DEFAULT NULL,
  PRIMARY KEY (`file_seq`),
  KEY `idx_sbom_file_memb_upload` (`memb_seq`,`upload_dt`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

DROP TABLE IF EXISTS `scan_result`;
CREATE TABLE `scan_result` (
  `result_seq` bigint(20) NOT NULL AUTO_INCREMENT,
  `cve_id` varchar(255) DEFAULT NULL,
  `file_seq` bigint(20) DEFAULT NULL,
  `fixed_ver` varchar(255) DEFAULT NULL,
  `pkg_name` varchar(255) DEFAULT NULL,
  `pkg_type` varchar(255) DEFAULT NULL,
  `pkg_version` varchar(255) DEFAULT NULL,
  `cvss_score` decimal(3,1) DEFAULT NULL,
  `scan_dt` datetime(6) DEFAULT NULL,
  `severity` varchar(255) DEFAULT NULL,
  `source` varchar(255) DEFAULT NULL,
  `vuln_id` varchar(255) DEFAULT NULL,
  `cvss_version` varchar(10) DEFAULT NULL,
  `epss_score` double DEFAULT NULL,
  `kev_yn` varchar(1) DEFAULT NULL,
  PRIMARY KEY (`result_seq`),
  KEY `idx_scan_result_file_seq` (`file_seq`)
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

DROP TABLE IF EXISTS `vuln_list`;
CREATE TABLE `vuln_list` (
  `VULN_SEQ` int(11) NOT NULL AUTO_INCREMENT,
  `LIB_SEQ` int(11) NOT NULL,
  `CVE_ID` varchar(50) NOT NULL,
  `CVSS_SCORE` int(11) DEFAULT NULL,
  `SEVERITY` varchar(20) NOT NULL,
  `SOLUTION` text DEFAULT NULL,
  `PATCH_VER` varchar(50) DEFAULT NULL,
  PRIMARY KEY (`VULN_SEQ`),
  KEY `LIB_SEQ` (`LIB_SEQ`),
  CONSTRAINT `vuln_list_ibfk_1` FOREIGN KEY (`LIB_SEQ`) REFERENCES `lib_list` (`LIB_SEQ`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=latin1 COLLATE=latin1_swedish_ci;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
